"""Flask app for the live events dashboard, plus its self-signed TLS setup.

Kept the dashboard deliberately simple -- the page just polls a tiny JSON
api every few seconds and re-renders the table with plain JS. No build
step, no frontend framework, no npm nonsense.
"""

from __future__ import annotations

import datetime
import ipaddress
import logging
import math
import secrets
import sys
import threading
import time
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from flask import Flask, Response, flash, g, jsonify, redirect, render_template, request, session

from src.auth import CSRF_HEADER, ROLE_ADMIN, admin_required, csrf_token, login_required, passive_session
from src.block_management import ACTOR_LOCAL, BlockFailed, BlockManager, BlockRefused, printable
from src.config import (
    AssetsConfig,
    AuthConfig,
    Config,
    IncidentsConfig,
    LiveStreamConfig,
    ReportsConfig,
    validate_live_stream,
)
from src.database import Database

logger = logging.getLogger("netsentry.web")

# sent with every dashboard response
SECURITY_HEADERS: Dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
}

# every event_type a detector can raise (the `name` of each class in
# src/detectors.py). The distribution endpoint always reports all of these,
# zero-filled, so the chart's categories don't jump around as events arrive.
EVENT_TYPES: Tuple[str, ...] = (
    "PORT_SCAN",
    "ARP_SPOOF",
    "SYN_FLOOD",
    "TRAFFIC_ANOMALY",
    "DNS_TUNNEL",
    "TLS_ANOMALY",
    "ML_ANOMALY",
    "BRUTE_FORCE",
    "ICMP_FLOOD",
    "PING_SWEEP",
    "ICMP_OVERSIZED",
    "DHCP_STARVATION",
    "ROGUE_DHCP_SERVER",
    "BEACONING",
    "DATA_EXFILTRATION",
    "NDP_SPOOF",
    "ROGUE_RA",
    "RA_FLOOD",
    "ROGUE_DHCPV6_SERVER",
    "NEW_DEVICE",
    "MAC_FLOODING",
)

# ?range= value -> (window length, bucket size), both in seconds. Buckets are
# sized so each range comes out at a readable number of points (60/24/28).
STATS_RANGES: Dict[str, Tuple[int, int]] = {
    "1h": (3600, 60),
    "24h": (86400, 3600),
    "7d": (7 * 86400, 6 * 3600),
}
DEFAULT_STATS_RANGE = "24h"


def _stats_window(
    range_key: str, now: Optional[datetime.datetime] = None
) -> Tuple[List[datetime.datetime], int]:
    """Bucket start times (UTC, oldest first) covering range_key, plus the
    bucket size in seconds. Buckets are aligned to whole multiples of the
    bucket size, so the last one is the bucket that contains now."""
    span, bucket_seconds = STATS_RANGES[range_key]
    now = now or datetime.datetime.now(datetime.timezone.utc)
    last_start = int(now.timestamp()) // bucket_seconds * bucket_seconds
    count = span // bucket_seconds
    starts = [
        datetime.datetime.fromtimestamp(
            last_start - (count - 1 - i) * bucket_seconds, tz=datetime.timezone.utc
        )
        for i in range(count)
    ]
    return starts, bucket_seconds


def cookie_secure_enabled(setting: Any, tls: bool) -> bool:
    """auth.cookie_secure ("auto", "true" or "false"; YAML may also hand
    over a real bool) -> whether session cookies get the Secure flag.
    "auto" means: whenever the dashboard is served over TLS."""
    value = str(setting).strip().lower()
    if value == "true":
        return True
    if value == "false":
        return False
    return tls


def _init_sessions(app: Flask, auth_config: AuthConfig, tls: bool) -> None:
    """Flask's signed session cookie, set up for dashboard logins: signed
    with the persistent key at auth.secret_key_path, HttpOnly, SameSite=Lax,
    Secure per auth.cookie_secure, and expiring with the session lifetime."""
    from src.auth import load_or_create_secret_key

    app.secret_key = load_or_create_secret_key(auth_config.secret_key_path)
    app.config.update(
        SESSION_COOKIE_NAME="netsentry_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=cookie_secure_enabled(auth_config.cookie_secure, tls),
        PERMANENT_SESSION_LIFETIME=datetime.timedelta(
            minutes=auth_config.session_lifetime_minutes
        ),
    )


def _error_response(message: str, status: int) -> Any:
    """An error in the shape the caller expects: the existing API error
    style ({"error": ...}) for /api/ requests, a plain page otherwise."""
    if request.path.startswith("/api/"):
        return jsonify({"error": message}), status
    return Response(message, status, mimetype="text/plain")


GENERIC_LOGIN_ERROR = "Invalid username or password."
LOCKED_OUT_ERROR = "Too many failed sign-in attempts. Please try again later."
NO_USERS_MESSAGE = (
    "Dashboard authentication is enabled but no user accounts exist, so the dashboard "
    "refuses all requests. Create the first admin from the CLI: "
    "python main.py --create-user NAME --role admin "
    "(Docker: docker compose exec netsentry python main.py --create-user NAME --role admin)"
)


def _init_auth(
    app: Flask, database: Database, auth_config: AuthConfig, clock: Callable[[], float]
) -> None:
    """Request hooks, template helpers and the login route for the session
    login. Only called when auth.enabled is on."""
    from src import auth

    limiter = auth.LoginLimiter(
        auth_config.max_failed_logins, auth_config.lockout_minutes * 60, clock=clock
    )
    app.config["NETSENTRY_LOGIN_LIMITER"] = limiter
    lifetime_seconds = auth_config.session_lifetime_minutes * 60
    idle_seconds = auth_config.idle_timeout_minutes * 60

    if database.count_users() == 0:
        logger.warning(NO_USERS_MESSAGE)

    @app.before_request
    def _require_first_admin() -> Any:
        # checked per request, so the dashboard unlocks as soon as the
        # first account is created from the CLI -- no restart needed
        if request.endpoint != "healthz" and database.count_users() == 0:
            return render_template("setup_required.html"), 503
        return None

    @app.before_request
    def _check_csrf() -> Any:
        if auth.csrf_check_needed() and not auth.csrf_token_valid():
            return _error_response(
                "Missing or invalid CSRF token. Reload the page and try again.", 400
            )
        return None

    @app.before_request
    def _load_user() -> None:
        # a passive view (the live stream) is checked but isn't activity
        passive = auth.is_passive_view(app.view_functions.get(request.endpoint or ""))
        g.current_user = auth.load_session_user(
            database, clock(), lifetime_seconds, idle_seconds, touch=not passive
        )

    @app.context_processor
    def _auth_template_helpers() -> Dict[str, Any]:
        return {"csrf_token": auth.csrf_token, "current_user": g.get("current_user")}

    @app.route("/login", methods=["GET", "POST"])
    def login() -> Any:
        """The sign-in form (GET) and its submission (POST). Failures get
        the same message, and take about the same time, whether or not the
        username exists; too many failures per username or client IP lock
        further attempts out for auth.lockout_minutes."""
        next_url = auth.safe_next_url(request.values.get("next"))
        if request.method == "GET":
            if g.current_user is not None:
                return redirect(next_url)
            return render_template("login.html", next_url=next_url, username="", error=None)

        # no real username is longer than 32 characters; capping it keeps
        # oversized junk out of the limiter's keys (memory) and the log
        username = (request.form.get("username") or "").strip()[:64]
        password = request.form.get("password") or ""
        client_ip = request.remote_addr
        keys = auth.limiter_keys(username, client_ip)

        def _failed(message: str, status: int) -> Any:
            page = render_template(
                "login.html", next_url=next_url, username=username, error=message
            )
            return page, status

        if limiter.is_locked(*keys):
            logger.warning("Dashboard login refused for %r from %s: locked out", username, client_ip)
            return _failed(LOCKED_OUT_ERROR, 429)

        user = database.get_user_by_username(username) if username else None
        if len(password) <= auth.MAX_PASSWORD_LENGTH:
            valid = auth.verify_password(user.password_hash if user else None, password)
        else:
            valid = auth.verify_password(None, "")  # same work, never a match
        # a stored account always has an id; checked so the type is known too
        if not valid or user is None or user.disabled or user.id is None:
            limiter.record_failure(*keys)
            logger.warning("Failed dashboard login for %r from %s", username, client_ip)
            return _failed(GENERIC_LOGIN_ERROR, 401)

        limiter.reset(keys[0])
        now = clock()
        auth.start_login_session(user.id, now)
        database.update_last_login(user.id, datetime.datetime.fromtimestamp(now, tz=datetime.timezone.utc))
        logger.info("User %r signed in to the dashboard from %s", user.username, client_ip)
        return redirect(next_url)

    @app.route("/logout", methods=["POST"])
    def logout() -> Any:
        """Signs out (POST only, so it carries a CSRF token -- a link or
        image on another site can't sign anyone out)."""
        user = g.get("current_user")
        key = auth.current_session_key()
        auth.end_login_session()
        if key is not None:
            for on_session_end in app.config.get("NETSENTRY_SESSION_END_HOOKS", []):
                on_session_end(key)
        if user is not None:
            logger.info("User %r signed out of the dashboard", user.username)
        return redirect("/login")


def _init_user_management(app: Flask, database: Database, auth_config: AuthConfig) -> None:
    """The admin-only user management page at /admin/users: list, create,
    reset password, change role, disable/enable and delete accounts. Every
    action is a CSRF-protected POST (checked by _init_auth's hook) and goes
    through the same rules as the CLI (src/auth.py), including the
    last-admin and own-account protections."""
    from src import auth

    min_length = auth_config.min_password_length

    def _back() -> Any:
        return redirect("/admin/users")

    def _run(action: Callable[[], str]) -> Any:
        try:
            flash(action(), "success")
        except auth.AccountError as exc:
            flash(str(exc), "error")
        return _back()

    def _target(user_id: int) -> str:
        user = database.get_user(user_id)
        if user is None:
            raise auth.AccountError("That user no longer exists.")
        return user.username

    def _new_password() -> str:
        password = request.form.get("password") or ""
        if password != (request.form.get("confirm") or ""):
            raise auth.AccountError("The passwords don't match.")
        return password

    def _actor() -> str:
        return g.current_user.username

    @app.route("/admin/users", methods=["GET"])
    @auth.admin_required
    def admin_users() -> Any:
        return render_template(
            "admin_users.html", users=database.list_users(), min_password_length=min_length
        )

    @app.route("/admin/users", methods=["POST"])
    @auth.admin_required
    def admin_create_user() -> Any:
        def action() -> str:
            username = (request.form.get("username") or "").strip()
            role = request.form.get("role") or auth.ROLE_VIEWER
            user = auth.create_account(database, username, _new_password(), role, min_length)
            logger.info("Admin %r created dashboard user %r (%s)", _actor(), user.username, role)
            return f"Created {user.role} {user.username!r}."

        return _run(action)

    @app.route("/admin/users/<int:user_id>/password", methods=["POST"])
    @auth.admin_required
    def admin_reset_password(user_id: int) -> Any:
        def action() -> str:
            user = auth.set_account_password(database, _target(user_id), _new_password(), min_length)
            logger.info("Admin %r reset the password of %r", _actor(), user.username)
            return f"Password for {user.username!r} updated."

        return _run(action)

    @app.route("/admin/users/<int:user_id>/role", methods=["POST"])
    @auth.admin_required
    def admin_set_role(user_id: int) -> Any:
        def action() -> str:
            user = auth.set_account_role(database, _target(user_id), request.form.get("role") or "")
            logger.info("Admin %r set the role of %r to %s", _actor(), user.username, user.role)
            return f"{user.username!r} is now {user.role}."

        return _run(action)

    def _set_disabled(user_id: int, disabled: bool) -> Any:
        def action() -> str:
            user = auth.set_account_disabled(
                database, _target(user_id), disabled, acting_user_id=g.current_user.id
            )
            verb = "disabled" if disabled else "enabled"
            logger.info("Admin %r %s dashboard user %r", _actor(), verb, user.username)
            return f"{user.username!r} {verb}."

        return _run(action)

    @app.route("/admin/users/<int:user_id>/disable", methods=["POST"])
    @auth.admin_required
    def admin_disable_user(user_id: int) -> Any:
        return _set_disabled(user_id, True)

    @app.route("/admin/users/<int:user_id>/enable", methods=["POST"])
    @auth.admin_required
    def admin_enable_user(user_id: int) -> Any:
        return _set_disabled(user_id, False)

    @app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
    @auth.admin_required
    def admin_delete_user(user_id: int) -> Any:
        def action() -> str:
            username = _target(user_id)
            auth.delete_account(database, username, acting_user_id=g.current_user.id)
            logger.info("Admin %r deleted dashboard user %r", _actor(), username)
            return f"Deleted {username!r}."

        return _run(action)


# page size limits for the block history and audit log endpoints
DEFAULT_PAGE_SIZE = 25
MAX_PAGE_SIZE = 100
AUDIT_ACTIONS: Tuple[str, ...] = ("block", "unblock", "change_duration")


def _page_args() -> Tuple[int, int]:
    """(page, per_page) from ?page= (1-based) and ?per_page=, clamped."""
    page = max(1, request.args.get("page", default=1, type=int) or 1)
    per_page = request.args.get("per_page", default=DEFAULT_PAGE_SIZE, type=int) or DEFAULT_PAGE_SIZE
    return page, min(max(1, per_page), MAX_PAGE_SIZE)


def _paged(entries: List[Dict[str, Any]], total: int, page: int, per_page: int) -> Dict[str, Any]:
    return {
        "entries": entries,
        "page": page,
        "per_page": per_page,
        "total": total,
        "pages": max(1, math.ceil(total / per_page)),
    }


def is_loopback_host(host: Optional[str]) -> bool:
    """True if host (a bind address, or a Host header's hostname) only
    means this machine: 127.0.0.1, ::1, localhost -- not 0.0.0.0, a LAN
    address, a domain name etc."""
    host = (host or "").strip().lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


NETWORK_WRITE_REFUSED = (
    "Blocking and unblocking from the dashboard needs dashboard accounts when it can be "
    "reached over the network: set auth.enabled: true and sign in as an admin (see README.md "
    "'Managing Blocked IPs'). Without authentication the page stays read-only unless the "
    "dashboard only listens on localhost."
)
LOCAL_CSRF_REFUSED = "Missing or invalid CSRF token. Reload the page and try again."
# most entries one bulk unblock may name
MAX_BULK_UNBLOCK = 500


def _is_local_request(bind_host: Optional[str]) -> bool:
    """The dashboard only listens on loopback, the request came from
    loopback, and the Host header names a loopback host (so a DNS-rebinding
    page can't pass as local) -- the auth-off rule for write actions."""
    hostname = urlsplit("//" + (request.host or "")).hostname
    try:
        remote_is_loopback = ipaddress.ip_address(request.remote_addr or "").is_loopback
    except ValueError:
        remote_is_loopback = False
    return is_loopback_host(bind_host) and remote_is_loopback and is_loopback_host(hostname)


def _init_block_management(
    app: Flask,
    database: Database,
    manager: BlockManager,
    auth_enabled: bool,
    bind_host: Optional[str],
) -> None:
    """The Blocked IPs management endpoints: block history and the audit
    log (read by both roles), and the admin-only write actions -- block,
    unblock, bulk unblock and change duration. Only called when
    block_management.enabled is on; the active blocks list is
    /api/blocked_ips, which always exists.

    With auth enabled, writes need the admin role (the existing
    admin_required decorator) and the session CSRF token (checked for
    every POST by _init_auth's hook). With auth off there are no accounts,
    so writes are only allowed while the dashboard listens on localhost
    and the request really is local -- the desktop app's case -- and they
    must carry this app's own CSRF token (local_csrf_token), which only a
    page served by this dashboard knows. Anonymous firewall changes over a
    network are never allowed."""
    local_csrf_token = secrets.token_urlsafe(32)
    app.config["NETSENTRY_LOCAL_CSRF_TOKEN"] = local_csrf_token
    app.config["NETSENTRY_BLOCK_MANAGER"] = manager

    def _request_is_local() -> bool:
        """The dashboard only listens on loopback, the request came from
        loopback, and the Host header names a loopback host -- the last one
        stops a DNS-rebinding page (evil.example resolving to 127.0.0.1)
        from talking to the dashboard as if it were local."""
        hostname = urlsplit("//" + (request.host or "")).hostname
        try:
            remote_is_loopback = ipaddress.ip_address(request.remote_addr or "").is_loopback
        except ValueError:
            remote_is_loopback = False
        return is_loopback_host(bind_host) and remote_is_loopback and is_loopback_host(hostname)

    def write_refusal() -> Optional[str]:
        """Why this request may not change blocks (None if it may). With
        auth on, role and CSRF are already enforced elsewhere."""
        if auth_enabled:
            return None
        return None if _request_is_local() else NETWORK_WRITE_REFUSED

    app.config["NETSENTRY_BLOCK_WRITE_REFUSAL"] = write_refusal

    def _actor() -> str:
        user = g.get("current_user")
        return user.username if auth_enabled and user is not None else ACTOR_LOCAL

    def _body() -> Dict[str, Any]:
        body = request.get_json(silent=True)
        return body if isinstance(body, dict) else {}

    def _audit_refusal(action: str, target: str, actor: str, rule: str, message: str) -> None:
        from src.database import AuditEntry

        database.add_audit_entry(
            AuditEntry(
                actor=printable(actor, 64) or "unknown",
                action=action,
                target=printable(target, 64) or "-",
                result="refused",
                details=printable(f"refused by rule '{rule}': {message}", 500),
            )
        )
        logger.warning("Block management: %s %s %s refused (%s)", actor, action, target, rule)

    def write_endpoint(action: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """admin_required, plus the auth-off localhost rule and local CSRF
        token, with refusals written to the audit log."""

        def decorate(view: Callable[..., Any]) -> Callable[..., Any]:
            guarded = admin_required(view)

            @wraps(view)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                target = str(_body().get("target") or kwargs.get("block_id") or "-")
                user = g.get("current_user")
                if auth_enabled and user is not None and user.role != ROLE_ADMIN:
                    _audit_refusal(action, target, user.username, "admin_required", "the admin role is required")
                    return guarded(*args, **kwargs)  # the decorator answers 403
                refusal = write_refusal()
                if refusal:
                    _audit_refusal(action, target, "anonymous", "network_write_without_auth", refusal)
                    return jsonify({"error": refusal, "rule": "network_write_without_auth"}), 403
                if not auth_enabled and not secrets.compare_digest(
                    request.headers.get(CSRF_HEADER, ""), local_csrf_token
                ):
                    return jsonify({"error": LOCAL_CSRF_REFUSED}), 400
                return guarded(*args, **kwargs)

            return wrapper

        return decorate

    def _refused(exc: BlockRefused) -> Any:
        status = 404 if exc.rule == "not_found" else 400
        return jsonify({"error": str(exc), "rule": exc.rule}), status

    def _done(result: Any, status: int = 200) -> Any:
        return (
            jsonify({"message": result.message, "applied": result.applied, "block": result.block.to_dict()}),
            status,
        )

    @app.route("/blocks")
    @login_required
    def blocks_page() -> Any:
        """The Blocked IPs management page: active blocks, history and the
        audit log for everyone signed in; the write controls only for those
        allowed to use them."""
        user = g.get("current_user")
        is_admin = not auth_enabled or (user is not None and user.role == ROLE_ADMIN)
        refusal = write_refusal() if is_admin else None
        settings = manager.settings
        return render_template(
            "blocks.html",
            refresh_interval=app.config["NETSENTRY_REFRESH_INTERVAL"],
            is_admin=is_admin,
            can_write=is_admin and refusal is None,
            write_refusal=refusal,
            page_csrf_token=csrf_token() if auth_enabled else local_csrf_token,
            default_duration=settings.default_duration_minutes,
            max_duration=settings.max_duration_minutes,
            allow_permanent=settings.allow_permanent,
            dry_run=manager.dry_run,
        )

    @app.route("/api/blocks/history")
    @login_required
    def api_block_history() -> Any:
        """Lifted blocks (expired or removed), most recently lifted first,
        paginated with ?page= and ?per_page=."""
        page, per_page = _page_args()
        entries = database.get_block_history(limit=per_page, offset=(page - 1) * per_page)
        return jsonify(_paged([e.to_dict() for e in entries], database.count_block_history(), page, per_page))

    @app.route("/api/blocks/audit")
    @login_required
    def api_block_audit() -> Any:
        """The block management audit log, newest first, paginated with
        ?page= and ?per_page=, optionally filtered by ?action= and ?user=.
        Read-only: nothing can change or delete an entry through the API.
        Also lists the known actions and users, for the filter menus."""
        page, per_page = _page_args()
        action = request.args.get("action") or None
        actor = request.args.get("user") or None
        entries = database.get_audit_entries(
            limit=per_page, offset=(page - 1) * per_page, action=action, actor=actor
        )
        payload = _paged(
            [e.to_dict() for e in entries], database.count_audit_entries(action, actor), page, per_page
        )
        payload["actions"] = list(AUDIT_ACTIONS)
        payload["users"] = database.list_audit_actors()
        return jsonify(payload)

    @app.route("/api/blocks", methods=["POST"])
    @write_endpoint("block")
    def api_block() -> Any:
        """Blocks an IP or CIDR range: JSON {"target", "duration_minutes"
        (omitted or null = the default, 0 = permanent), "reason"}. 201 on
        success; 400 with the rule name if refused; 502 if the firewall
        command failed."""
        body = _body()
        try:
            result = manager.block(
                str(body.get("target") or ""),
                body.get("duration_minutes"),
                str(body.get("reason") or ""),
                actor=_actor(),
                requester_ip=request.remote_addr,
            )
        except BlockRefused as exc:
            return _refused(exc)
        except BlockFailed as exc:
            return jsonify({"error": str(exc)}), 502
        return _done(result, 201)

    @app.route("/api/blocks/<int:block_id>/unblock", methods=["POST"])
    @write_endpoint("unblock")
    def api_unblock(block_id: int) -> Any:
        """Lifts one active block, automatic or manual. 502 (and the block
        stays listed) if the firewall command fails."""
        try:
            return _done(manager.unblock(block_id, actor=_actor()))
        except BlockRefused as exc:
            return _refused(exc)
        except BlockFailed as exc:
            return jsonify({"error": str(exc)}), 502

    @app.route("/api/blocks/unblock", methods=["POST"])
    @write_endpoint("unblock")
    def api_bulk_unblock() -> Any:
        """Lifts several blocks: JSON {"ids": [...]}. Each one is handled
        (and audited) on its own; the response lists how each went."""
        ids = _body().get("ids")
        if (
            not isinstance(ids, list)
            or not ids
            or len(ids) > MAX_BULK_UNBLOCK
            or not all(isinstance(i, int) and not isinstance(i, bool) for i in ids)
        ):
            return jsonify({"error": f"Send \"ids\": a list of 1 to {MAX_BULK_UNBLOCK} block ids."}), 400
        results = manager.unblock_many(ids, actor=_actor())
        return jsonify(
            {"results": [{"id": block_id, "ok": ok, "message": message} for block_id, ok, message in results]}
        )

    @app.route("/api/blocks/<int:block_id>/duration", methods=["POST"])
    @write_endpoint("change_duration")
    def api_change_duration(block_id: int) -> Any:
        """Extends or shortens an active block: JSON {"duration_minutes"}
        counted from now (0 = permanent)."""
        try:
            return _done(manager.change_duration(block_id, _body().get("duration_minutes"), actor=_actor()))
        except BlockRefused as exc:
            return _refused(exc)


# headers of every /api/stream response. No Content-Encoding and
# no-transform: the stream must never be compressed or held back by a
# proxy; X-Accel-Buffering asks nginx not to buffer it. Connection isn't
# set: it's a hop-by-hop header that a WSGI application may not send
# (PEP 3333); Werkzeug's server and any proxy in front manage it.
STREAM_HEADERS: Dict[str, str] = {
    "Cache-Control": "no-cache, no-transform",
    "X-Accel-Buffering": "no",
}
STREAM_CONTENT_TYPE = "text/event-stream; charset=utf-8"
# rows the dashboard's Live panel keeps on screen (the oldest go first)
LIVE_ROW_CAP = 200
STREAM_DISABLED = "The live stream is disabled (live_stream.enabled in config.yaml)."
CROSS_ORIGIN_REFUSED = "Cross-origin requests for the live stream are not allowed."


def same_origin_request() -> bool:
    """False when the request carries an Origin header that isn't this
    dashboard's own scheme-less host and port (the Host header), or isn't
    an http(s) origin at all ("null" from sandboxed pages and files).
    Browsers send Origin on cross-origin EventSource requests, so another
    site can't hold a stream open through a signed-in browser. No Origin
    (a same-origin GET, curl) is allowed."""
    origin = request.headers.get("Origin")
    if origin is None:
        return True
    parts = urlsplit(origin.strip())
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return False
    return parts.netloc.lower() == (request.host or "").lower()


def _call_once(action: Callable[[], None]) -> Callable[[], None]:
    """action wrapped so that only its first call does anything, however
    many of a stream's cleanup paths end up calling it."""
    lock = threading.Lock()
    done = [False]

    def run() -> None:
        with lock:
            if done[0]:
                return
            done[0] = True
        action()

    return run


def _init_live_stream(
    app: Flask,
    database: Database,
    settings: LiveStreamConfig,
    clock: Callable[[], float],
    auth_config: Optional[AuthConfig] = None,
    incidents: bool = False,
) -> None:
    """/api/stream: new events pushed to the dashboard over Server-Sent
    Events, read from the database by one shared poller per process (see
    src/live_stream/ and docs/live-stream-design.md). Read-only, and behind
    the same login rules as every other API endpoint.

    auth_config is given when auth is enabled: every open stream then
    re-checks its login session and ends with an "auth" frame once it has
    expired, gone idle, lost its account or signed out."""
    from src import auth
    from src.live_stream.hub import LiveStream, StreamUnavailable, parse_last_event_id
    from src.live_stream.limits import Refusal
    from src.live_stream.sessions import SessionGuard

    for warning in validate_live_stream(settings):
        logger.warning(warning)
    hub = LiveStream(database, settings, clock=clock, incidents=incidents)
    app.config["NETSENTRY_LIVE_STREAM"] = hub

    if auth_config is not None:
        app.config.setdefault("NETSENTRY_SESSION_END_HOOKS", []).append(hub.end_session)

        @app.before_request
        def _record_session_activity() -> None:
            # every real request of a session with an open stream keeps
            # that stream's idle timer going; the stream itself doesn't
            if g.get("current_user") is not None and not auth.is_passive_view(
                app.view_functions.get(request.endpoint or "")
            ):
                hub.activity.touch(auth.current_session_key(), clock())

    def _session_guard() -> Optional[SessionGuard]:
        """This request's session as a SessionGuard (auth enabled only)."""
        if auth_config is None:
            return None
        user = g.get("current_user")
        key = auth.current_session_key()
        if user is None or user.id is None or key is None:
            return None
        now = clock()
        hub.activity.open(key, float(session.get(auth.SESSION_LAST_SEEN, key[1])))
        return SessionGuard(
            database=database,
            activity=hub.activity,
            key=key,
            user_id=user.id,
            started=key[1],
            lifetime_seconds=auth_config.session_lifetime_minutes * 60,
            idle_seconds=auth_config.idle_timeout_minutes * 60,
            recheck_seconds=settings.session_recheck_seconds,
            # the request was just checked by the auth hooks
            next_check=now + settings.session_recheck_seconds,
        )

    @app.route("/api/stream")
    @passive_session
    @login_required
    def api_stream() -> Any:
        """The live event stream (text/event-stream). Frames: hello, event,
        summary, dropped and auth -- see README.md "Live Event Stream". A
        reconnecting browser sends Last-Event-ID; ?last_event_id= does the
        same for a page that opens a new stream itself. Neither carries
        anything but an event id: the session cookie authenticates."""
        if not same_origin_request():
            return jsonify({"error": CROSS_ORIGIN_REFUSED}), 403
        if not hub.enabled:
            return jsonify({"error": STREAM_DISABLED}), 404
        last_event_id = parse_last_event_id(request.headers.get("Last-Event-ID"))
        if last_event_id is None:
            last_event_id = parse_last_event_id(request.args.get("last_event_id"))
        # the client address exactly as the rest of the dashboard sees it:
        # NetSentry has no trusted-proxy setting, so X-Forwarded-For is ignored
        client_ip = request.remote_addr or ""
        user = g.get("current_user")
        user_key = str(user.id) if user is not None and user.id is not None else None
        lease = hub.limits.acquire(user_key, client_ip)
        if isinstance(lease, Refusal):
            return (
                jsonify({"error": lease.message, "limit": lease.limit}),
                429,
                {"Retry-After": str(lease.retry_after)},
            )
        session_key = auth.current_session_key() if auth_config is not None else None
        guard: Optional[SessionGuard] = None

        def _undo() -> None:
            lease.release()
            if guard is not None:
                hub.activity.close(guard.key)

        try:
            guard = _session_guard()
            subscriber, hello = hub.open(
                last_event_id, user_key=user_key, client_ip=client_ip, session_key=session_key
            )
        except StreamUnavailable as exc:
            _undo()
            return jsonify({"error": str(exc)}), 503, {"Retry-After": "5"}
        except BaseException:
            _undo()
            raise

        def _end() -> None:
            try:
                hub.close(subscriber)
            finally:
                lease.release()
                if guard is not None:
                    hub.activity.close(guard.key)

        cleanup = _call_once(_end)
        response = Response(
            hub.stream(subscriber, hello, guard=guard, on_close=cleanup),
            content_type=STREAM_CONTENT_TYPE,
            headers=STREAM_HEADERS,
        )
        # also when the generator never ran (client gone before the first byte)
        response.call_on_close(cleanup)
        return response

    @app.route("/api/stream/status")
    @login_required
    def api_stream_status() -> Any:
        """Read-only live stream status for both roles: whether it's on,
        how many streams are open (counts only, never who or from where),
        the limits, the poll interval and whether the poller is running."""
        return jsonify(hub.status())


# bandit B107: an empty password means legacy Basic Auth is off, not a credential
def create_app(  # nosec B107
    database: Database,
    refresh_interval: int = 5,
    username: str = "",
    password: str = "",
    reports_config: Optional[ReportsConfig] = None,
    auth_config: Optional[AuthConfig] = None,
    tls: bool = False,
    clock: Callable[[], float] = time.time,
    disable_auth: bool = False,
    block_manager: Optional[BlockManager] = None,
    bind_host: Optional[str] = None,
    siem_status: Optional[Callable[[], Dict[str, Any]]] = None,
    live_stream_config: Optional[LiveStreamConfig] = None,
    plugin_host: Optional[Any] = None,
    incidents_config: Optional[IncidentsConfig] = None,
    assets_config: Optional[AssetsConfig] = None,
) -> Flask:
    """Builds the Flask app. refresh_interval just gets passed through to the
    template so the JS knows how often to poll. username/password enable
    basic auth, but only if you set both -- leave either blank and auth is
    just off (fine for localhost-only use, wouldn't recommend exposing this
    to the internet without at least setting these though). reports_config
    (the config's reports section) sizes the tables in /api/report's PDFs.

    auth_config (the config's auth section) with `enabled: true` switches
    to user accounts with a session login instead (see src/auth.py), and
    Basic Auth is then ignored. tls says whether the dashboard is served
    over https (for auth.cookie_secure: auto). clock is injectable so tests
    can move time forward instead of sleeping.

    disable_auth=True turns every kind of login off, whatever the other
    arguments say -- for desktop_app.py, which serves the dashboard on a
    loopback-only port to its own native window.

    block_manager does the manual blocking behind the Blocked IPs page (one
    with default, dry-run settings is made if none is given), and bind_host
    is the address the dashboard listens on (web.host) -- see README.md
    "Managing Blocked IPs" for why that matters when auth is off.

    siem_status returns the SIEM forwarding status shown on the dashboard
    (SiemForwarder.status in src/siem/dispatcher.py); without one, e.g.
    with --web-only, forwarding is reported as not running.

    live_stream_config (the config's live_stream section; the defaults if
    None) sets up /api/stream, the live event stream. Its LiveStream is
    app.config["NETSENTRY_LIVE_STREAM"]; call its shutdown() when the
    server stops.

    plugin_host is the capture's PluginHost (src/plugins/host.py) when
    plugins are enabled; /api/plugins reports on it. Without one (plugins
    off, or --web-only) plugins are reported as not running.

    incidents_config (the config's incidents section; the defaults if None)
    decides whether the incident pages and endpoints exist. They only read
    and annotate incidents; correlating them is the capture's job.

    assets_config (the config's assets section; the defaults if None) does
    the same for the device inventory.
    """
    app = Flask(__name__)
    app.config["NETSENTRY_DB"] = database
    app.config["NETSENTRY_REFRESH_INTERVAL"] = refresh_interval

    auth_enabled = bool(auth_config is not None and auth_config.enabled) and not disable_auth
    app.config["NETSENTRY_AUTH_ENABLED"] = auth_enabled
    app.config["NETSENTRY_CLOCK"] = clock
    # auth_enabled implies auth_config is set; both checked for the type checker
    if auth_enabled and auth_config is not None:
        _init_sessions(app, auth_config, tls)
        _init_auth(app, database, auth_config, clock)
        _init_user_management(app, database, auth_config)
    block_manager = block_manager or BlockManager(Config(), database)
    if block_manager.settings.enabled:
        _init_block_management(app, database, block_manager, auth_enabled, bind_host)
        if username or password:
            logger.info(
                "auth.enabled is on, so web.username/web.password (Basic Auth) are ignored."
            )

    incidents_config = incidents_config or IncidentsConfig()
    assets_config = assets_config or AssetsConfig()
    if incidents_config.enabled:
        # imported here: src/incidents/web.py uses this module's helpers
        from src.incidents.web import init_incidents

        init_incidents(app, database, auth_enabled, bind_host, devices=assets_config.enabled)
    if assets_config.enabled:
        from src.assets.web import init_assets

        init_assets(app, database, assets_config, auth_enabled, bind_host)

    # legacy Basic Auth, only when the session login isn't in use
    auth_required = bool(username and password) and not auth_enabled and not disable_auth

    @app.before_request
    def _require_auth():
        if not auth_required:
            return None
        auth = request.authorization
        valid = (
            auth is not None
            and secrets.compare_digest(auth.username or "", username)
            and secrets.compare_digest(auth.password or "", password)
        )
        if not valid:
            return Response(
                "Authentication required.",
                401,
                {"WWW-Authenticate": 'Basic realm="NetSentry"'},
            )
        return None

    @app.after_request
    def _security_headers(response: Response) -> Response:
        for header, value in SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        return response

    _init_live_stream(
        app,
        database,
        live_stream_config or LiveStreamConfig(),
        clock,
        auth_config if auth_enabled else None,
        incidents=incidents_config.enabled,
    )

    live_settings = app.config["NETSENTRY_LIVE_STREAM"].settings

    @app.route("/")
    @login_required
    def dashboard() -> str:
        """just renders the dashboard template"""
        from src.notifications import EVENT_SEVERITY, SEVERITY_LEVELS
        from src.webhooks.style import SEVERITY_STYLES

        return render_template(
            "dashboard.html",
            refresh_interval=refresh_interval,
            block_management=block_manager.settings.enabled,
            incidents=incidents_config.enabled,
            devices=assets_config.enabled,
            # the Live panel's settings and lookup tables (server data only)
            live_stream={"enabled": bool(live_settings.enabled), "row_cap": LIVE_ROW_CAP},
            event_types=list(EVENT_TYPES),
            event_severity={**EVENT_SEVERITY, "NEW_DEVICE": assets_config.new_device_severity},
            severity_levels=list(SEVERITY_LEVELS),
            severity_colors={level: style.color for level, style in SEVERITY_STYLES.items()},
            plugin_types=_plugin_types(),
            plugin_palette=_plugin_palette(),
            plugins_panel=_plugins_panel(),
        )

    def _plugins_panel() -> Dict[str, Any]:
        """The Plugins panel's settings: shown only with plugins running in
        this process; the disable button only for those allowed to use it."""
        if plugin_host is None:
            return {"enabled": False, "can_disable": False, "csrf": None}
        user = g.get("current_user")
        if auth_enabled:
            can_disable = user is not None and user.role == ROLE_ADMIN
        else:
            can_disable = _is_local_request(bind_host)
        token = (csrf_token() if auth_enabled else local_csrf_token) if can_disable else None
        return {"enabled": True, "can_disable": can_disable, "csrf": token}

    @app.route("/api/events")
    @login_required
    def api_events() -> Any:
        """JSON list of recent events, newest first. Takes optional query
        params: limit (default 100, capped at 1000 so nobody accidentally
        nukes the browser with a huge response), event_type, source_ip.
        Each event also carries `threat_intel`: the latest cached
        AbuseIPDB/VirusTotal lookup for its source IP, or null, and
        `device` if its source is a device of the inventory."""
        limit = min(request.args.get("limit", default=100, type=int) or 100, 1000)
        event_type = request.args.get("event_type") or None
        source_ip = request.args.get("source_ip") or None

        events = database.get_events(limit=limit, event_type=event_type, source_ip=source_ip)
        intel = database.get_threat_intel_for_ips([event.source_ip for event in events])
        devices: List[Any] = [None] * len(events)
        if assets_config.enabled:
            from src.assets.context import devices_for_events

            devices = devices_for_events(database, [(e.event_type, e.source_ip, e.details) for e in events])
        payload = []
        for event, device in zip(events, devices, strict=True):
            item = event.to_dict()
            cached = intel.get(event.source_ip)
            item["threat_intel"] = cached.to_dict() if cached else None
            if device is not None:
                item["device"] = device
            payload.append(item)
        return jsonify(payload)

    @app.route("/api/stats")
    @login_required
    def api_stats() -> Any:
        """total events + a breakdown by type, for the summary cards up top"""
        stats: Dict[str, Any] = {
            "total_events": database.count_events(),
            "by_type": database.event_type_counts(),
        }
        return jsonify(stats)

    def _requested_range() -> Optional[str]:
        """?range= value, DEFAULT_STATS_RANGE if omitted, None if invalid."""
        range_key = request.args.get("range") or DEFAULT_STATS_RANGE
        return range_key if range_key in STATS_RANGES else None

    def _bad_range() -> Tuple[Any, int]:
        valid = ", ".join(STATS_RANGES)
        return jsonify({"error": f"invalid range, expected one of: {valid}"}), 400

    @app.route("/api/stats/timeline")
    @login_required
    def api_stats_timeline() -> Any:
        """Event counts per time bucket, one series per event type, for the
        dashboard's timeline chart. ?range= is 1h (1-minute buckets), 24h
        (hourly, the default) or 7d (6-hourly). `buckets` holds each
        bucket's start time; every list in `series` lines up with it. Only
        types with at least one event in the window get a series."""
        range_key = _requested_range()
        if range_key is None:
            return _bad_range()

        starts, bucket_seconds = _stats_window(range_key)
        first = int(starts[0].timestamp())
        series: Dict[str, List[int]] = {}
        for timestamp, event_type in database.get_event_times_since(starts[0]):
            index = (int(timestamp.timestamp()) - first) // bucket_seconds
            if 0 <= index < len(starts):
                series.setdefault(event_type, [0] * len(starts))[index] += 1

        return jsonify(
            {
                "range": range_key,
                "bucket_seconds": bucket_seconds,
                "buckets": [start.isoformat() for start in starts],
                "series": series,
            }
        )

    @app.route("/api/stats/distribution")
    @login_required
    def api_stats_distribution() -> Any:
        """Total events per type within ?range= (same values as the timeline
        endpoint), for the dashboard's distribution chart. Every known type
        is included, zero-filled."""
        range_key = _requested_range()
        if range_key is None:
            return _bad_range()

        starts, _ = _stats_window(range_key)
        counts = database.event_type_counts(since=starts[0])
        by_type = {event_type: counts.pop(event_type, 0) for event_type in EVENT_TYPES}
        by_type.update(counts)  # anything not in EVENT_TYPES, just in case
        return jsonify(
            {
                "range": range_key,
                "total_events": sum(by_type.values()),
                "by_type": by_type,
            }
        )

    @app.route("/api/report")
    @login_required
    def api_report() -> Any:
        """A PDF summary report (see src/reports/) of the last ?range=: 1h,
        24h (the default), 7d or 30d, as a file download -- what the
        dashboard's "Download report" button fetches. Read-only, generated
        on the fly; nothing is written to the reports folder."""
        # imported here: src/reports reads EVENT_TYPES from this module
        from src.reports import ROLLING_RANGES, report_bytes, rolling_period

        range_key = request.args.get("range") or DEFAULT_STATS_RANGE
        if range_key not in ROLLING_RANGES:
            valid = ", ".join(ROLLING_RANGES)
            return jsonify({"error": f"invalid range, expected one of: {valid}"}), 400

        period = rolling_period(range_key)
        try:
            pdf = report_bytes(database, period, reports_config)
        except Exception:  # noqa: BLE001 - a broken report must not take the dashboard down
            app.logger.exception("Failed to generate a %s report", range_key)
            return jsonify({"error": "report generation failed, see the NetSentry log"}), 500
        return Response(
            pdf,
            mimetype="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{period.filename}"'},
        )

    @app.route("/api/blocked_ips")
    @login_required
    def api_blocked_ips() -> Any:
        """JSON list of currently-blocked IPs and ranges, automatic (see
        AutoBlocker in src/auto_block.py) and manual (the Blocked IPs page),
        newest first, with their source, creator, reason and dry-run flag."""
        blocked = database.get_blocked_ips()
        return jsonify([b.to_dict() for b in blocked])

    @app.route("/api/siem/status")
    @login_required
    def api_siem_status() -> Any:
        """Read-only SIEM forwarding status: per destination its state
        (connected, retrying, disabled, ...), events sent and dropped, and
        the last error and when it happened. Shows where events go (host
        and port, or a file name) but never credentials or file paths."""
        if siem_status is None:
            return jsonify({"enabled": False, "running": False, "destinations": []})
        try:
            return jsonify(siem_status())
        except Exception:  # noqa: BLE001 - a broken status must not take the dashboard down
            app.logger.exception("Failed to read the SIEM forwarding status")
            return jsonify({"error": "SIEM status unavailable, see the NetSentry log"}), 500

    @app.route("/api/plugins")
    @login_required
    def api_plugins() -> Any:
        """Read-only plugin status: per configured plugin its name, version,
        description, author, status (active, disabled, failed, refused),
        the reason in plain text, whether it is hash-pinned, the first 12
        characters of its hash, events emitted and dropped, errors and
        average milliseconds per packet. Never paths, tracebacks or plugin
        settings. There is deliberately no endpoint that loads, enables or
        installs a plugin."""
        if plugin_host is None:
            return jsonify({"enabled": False, "plugins": []})
        try:
            return jsonify({"enabled": True, "plugins": plugin_host.status()})
        except Exception:  # noqa: BLE001 - a broken status must not take the dashboard down
            app.logger.exception("Failed to read the plugin status")
            return jsonify({"error": "plugin status unavailable, see the NetSentry log"}), 500

    # a page served by this dashboard knows this token; with auth off it
    # guards the one plugin action like the block management writes
    local_csrf_token = app.config.setdefault("NETSENTRY_LOCAL_CSRF_TOKEN", secrets.token_urlsafe(32))

    @app.route("/api/plugins/<name>/disable", methods=["POST"])
    @login_required
    def api_plugin_disable(name: str) -> Any:
        """The one plugin action: stop a running plugin for the rest of this
        run (it is back at the next start). Admins only, CSRF protected,
        written to the audit log; with auth off, only from this machine
        while the dashboard listens on localhost. Takes no code, paths or
        settings."""
        from src.database import AuditEntry

        user = g.get("current_user")
        actor = user.username if auth_enabled and user is not None else ACTOR_LOCAL

        def audit(result: str, details: str) -> None:
            database.add_audit_entry(
                AuditEntry(
                    actor=printable(actor, 64) or "unknown",
                    action="plugin_disable",
                    target=printable(name, 64) or "-",
                    result=result,
                    details=printable(details, 500),
                )
            )

        if auth_enabled:
            if user is None or user.role != ROLE_ADMIN:
                audit("refused", "refused by rule 'admin_required': the admin role is required")
                return jsonify({"error": "the admin role is required"}), 403
        else:
            if not _is_local_request(bind_host):
                actor = "anonymous"
                audit("refused", f"refused by rule 'network_write_without_auth': {NETWORK_WRITE_REFUSED}")
                return jsonify({"error": NETWORK_WRITE_REFUSED, "rule": "network_write_without_auth"}), 403
            if not secrets.compare_digest(request.headers.get(CSRF_HEADER, ""), local_csrf_token):
                return jsonify({"error": LOCAL_CSRF_REFUSED}), 400
        from src.config import PLUGIN_NAME_PATTERN

        record = (
            plugin_host.record(name)
            if plugin_host is not None and PLUGIN_NAME_PATTERN.fullmatch(name)
            else None
        )
        if record is None or plugin_host is None:
            return jsonify({"error": "no such plugin"}), 404
        if not plugin_host.disable(name, f"disabled by {printable(actor, 64)} from the dashboard"):
            return jsonify({"error": f"plugin {name} is not running"}), 409
        audit("success", "disabled for the rest of this run")
        logger.warning("Plugin %s disabled from the dashboard by %s", name, printable(actor, 64))
        return jsonify({"message": f"plugin {name} is disabled until NetSentry restarts", "plugin": record.summary()})

    # deliberately public, even with auth.enabled: it reveals nothing but
    # "the dashboard is up", and the Docker HEALTHCHECK (and other uptime
    # monitors) can't sign in. Every other route needs @login_required.
    @app.route("/healthz")
    def healthz() -> Any:
        """just so uptime monitors have something to ping"""
        return jsonify({"status": "ok"})

    return app


def _plugin_types() -> Dict[str, Dict[str, str]]:
    """The loaded plugins' event types for the dashboard: label, color
    and the level the type counts as (src/plugins/registry.py). Empty
    unless plugins were loaded in this process."""
    if "src.plugins.registry" not in sys.modules:
        return {}
    from src.notifications import event_level
    from src.plugins import registry

    return {
        entry.event_type: {"label": entry.label, "color": entry.color, "severity": event_level(entry.event_type)}
        for entry in registry.registered()
    }


def _plugin_palette() -> List[str]:
    """The default colors for plugin event types."""
    from src.plugins.registry import PALETTE

    return list(PALETTE)


def ensure_self_signed_cert(cert_path: str | Path, key_path: str | Path) -> Tuple[Path, Path]:
    """Generates a self-signed cert for the dashboard, if you want https.

    This is only meant for hitting https://127.0.0.1 locally, not something
    a real CA would ever sign -- your browser will complain about it and
    that's expected, just click through. If both files already exist we
    just hand back the paths as-is; otherwise generates a fresh 2048-bit RSA
    cert (valid ~10 years, whatever) and writes both files before returning.
    """
    cert_path = Path(cert_path)
    key_path = Path(key_path)

    if cert_path.exists() and key_path.exists():
        return cert_path, key_path

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "netsentry.local")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.DNSName("netsentry"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    cert_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return cert_path, key_path
