"""The dashboard's device endpoints (registered by create_app() in
src/web.py when assets.enabled is on)."""

from __future__ import annotations

import io
import logging
import secrets
import time
from datetime import datetime, timezone
from functools import wraps
from typing import Any, Callable, Dict, Optional, Tuple

from flask import Flask, Response, g, jsonify, render_template, request

from src.assets import admin, store
from src.assets.export import write_csv
from src.assets.models import ROLES, STATES, Asset
from src.assets.store import SORTS, AssetFilter
from src.auth import CSRF_HEADER, ROLE_ADMIN, admin_required, csrf_token, login_required
from src.block_management import ACTOR_LOCAL
from src.config import AssetsConfig
from src.database import Database
from src.web import LOCAL_CSRF_REFUSED, _is_local_request

logger = logging.getLogger("netsentry.assets")

DEFAULT_PAGE_SIZE = 25
MAX_PAGE_SIZE = 200
MAX_SEARCH_LENGTH = 100
# the largest id sqlite can store
MAX_ID = 2**63 - 1
NOT_FOUND = "There is no such device."
NETWORK_WRITE_REFUSED = (
    "Changing devices from the dashboard needs dashboard accounts when it can be reached over the network: "
    "set auth.enabled: true and sign in as an admin (see README.md 'Device Discovery')."
)
ROLE_LABELS = {"gateway": "Gateway", "dhcp_server": "DHCP server", "dns_server": "DNS server"}
# parameter -> the values it may have
_CHOICES: Dict[str, Tuple[str, ...]] = {
    "state": STATES, "role": ROLES, "online": ("true", "false"), "sort": tuple(SORTS),
}


class BadParameter(ValueError):
    """A query parameter that can't be used; the message names it and never
    repeats its value."""


def _choice(name: str) -> Optional[str]:
    value = request.args.get(name) or None
    if value is not None and value not in _CHOICES[name]:
        raise BadParameter(f"{name} must be one of: {', '.join(_CHOICES[name])}")
    return value


def _text(name: str) -> Optional[str]:
    value = request.args.get(name, "").strip() or None
    if value is not None and len(value) > MAX_SEARCH_LENGTH:
        raise BadParameter(f"{name} must be at most {MAX_SEARCH_LENGTH} characters")
    return value


def _time(name: str) -> Optional[float]:
    value = request.args.get(name) or None
    if value is None:
        return None
    try:
        # "+00:00" arrives as " 00:00" when a client doesn't encode it, and
        # Python 3.10 doesn't read a final "Z"
        text = value.replace(" ", "+") if "T" in value else value
        moment = datetime.fromisoformat(f"{text[:-1]}+00:00" if text.endswith("Z") else text)
        return (moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment).timestamp()
    except (ValueError, OverflowError):
        raise BadParameter(f"{name} must be an ISO 8601 time") from None


def _filters() -> AssetFilter:
    online = _choice("online")
    return AssetFilter(
        state=_choice("state"), online=None if online is None else online == "true", role=_choice("role"),
        vendor=_text("vendor"), interface=_text("interface"), search=_text("search"),
        since=_time("since"), until=_time("until"),
    )


def _page() -> Tuple[int, int]:
    """(page, per_page) from ?page= (1-based) and ?per_page=, clamped."""
    page = min(max(1, request.args.get("page", default=1, type=int) or 1), 10**9)
    per_page = request.args.get("per_page", default=DEFAULT_PAGE_SIZE, type=int) or DEFAULT_PAGE_SIZE
    return page, min(max(1, per_page), MAX_PAGE_SIZE)


def init_assets(
    app: Flask, database: Database, settings: AssetsConfig, auth_enabled: bool = False, bind_host: Optional[str] = None
) -> None:
    """Registers the endpoints. Reading is for everyone signed in. Changes
    follow the block management rules: the admin role and the session's
    CSRF token with auth on, and with auth off only local requests to a
    dashboard that only listens on localhost, with this app's own token.
    Nothing but state, label and note can be changed, and nothing deleted."""
    local_csrf_token = app.config.setdefault("NETSENTRY_LOCAL_CSRF_TOKEN", secrets.token_urlsafe(32))

    def write_refusal() -> Optional[str]:
        """Why this request may not change devices (None if it may). With
        auth on, role and CSRF are enforced by admin_required and the
        hook every POST goes through."""
        return None if auth_enabled or _is_local_request(bind_host) else NETWORK_WRITE_REFUSED

    def actor() -> str:
        user = g.get("current_user")
        return user.username if auth_enabled and user is not None else ACTOR_LOCAL

    def write_endpoint(view: Callable[..., Any]) -> Callable[..., Any]:
        guarded = admin_required(view)

        @wraps(view)
        def wrapper(**arguments: int) -> Any:
            refusal = write_refusal()
            if refusal:
                logger.warning("A change to the device inventory from the network was refused (auth is off)")
                return jsonify({"error": refusal}), 403
            if not auth_enabled and not secrets.compare_digest(
                request.headers.get(CSRF_HEADER, "").encode(), local_csrf_token.encode()
            ):
                return jsonify({"error": LOCAL_CSRF_REFUSED}), 400
            if arguments.get("asset_id", 0) > MAX_ID:
                return jsonify({"error": NOT_FOUND}), 404
            try:
                return guarded(**arguments)
            except admin.AssetNotFound:
                return jsonify({"error": NOT_FOUND}), 404
            except ValueError as exc:
                return jsonify({"error": str(exc)}), 400

        return wrapper

    def write_context() -> Dict[str, Any]:
        """What a page needs to know about this user's rights: controls are
        only there for those allowed to use them."""
        user = g.get("current_user")
        is_admin = not auth_enabled or (user is not None and user.role == ROLE_ADMIN)
        refusal = write_refusal() if is_admin else None
        can_write = is_admin and refusal is None
        token = (csrf_token() if auth_enabled else local_csrf_token) if can_write else None
        return {"can_write": can_write, "write_refusal": refusal, "page_csrf_token": token}

    @app.route("/devices")
    @login_required
    def devices_page() -> Any:
        """The device list. The page loads its rows from the API."""
        return render_template(
            "devices.html",
            refresh_interval=app.config["NETSENTRY_REFRESH_INTERVAL"],
            filters=[
                ("state", "State", [(state, state.capitalize()) for state in STATES]),
                ("online", "Online", [("true", "Online"), ("false", "Offline")]),
                ("role", "Role", list(ROLE_LABELS.items())),
            ],
            **write_context(),
        )

    @app.route("/devices/<int:asset_id>")
    @login_required
    def device_page(asset_id: int) -> Any:
        """One device. The page loads its content from the API."""
        with database.transaction() as conn:
            if asset_id > MAX_ID or store.get_asset(conn, asset_id) is None:
                return NOT_FOUND, 404
        return render_template(
            "device.html", asset_id=asset_id, max_label_length=admin.MAX_LABEL_LENGTH,
            max_note_length=admin.MAX_NOTE_LENGTH, **write_context(),
        )

    def field(name: str) -> Any:
        """The one field of a JSON body; anything else in it is refused."""
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or set(body) != {name}:
            raise ValueError(f"the request must be JSON with exactly one field, {name}")
        return body[name]

    def online_since() -> float:
        return time.time() - settings.online_threshold_minutes * 60

    def entry(asset: Asset) -> Dict[str, Any]:
        """A device as the list shows it."""
        return {
            **asset.to_dict(),
            "online": asset.last_seen >= online_since(),
            "addresses": [address.to_dict() for address in asset.recent_addresses()],
            "service_count": len(asset.services),
        }

    @app.route("/api/devices")
    @login_required
    def api_devices() -> Any:
        """Devices, paginated with ?page= and ?per_page=, sorted with
        ?sort= and filtered with ?state=, ?online=, ?role=, ?vendor=,
        ?interface=, ?search=, ?since= and ?until= (ISO times)."""
        try:
            filters, sort = _filters(), _choice("sort") or "last_seen"
        except BadParameter as exc:
            return jsonify({"error": str(exc)}), 400
        page, per_page = _page()
        with database.transaction() as conn:
            assets, total = store.list_assets(conn, filters, online_since(), per_page, (page - 1) * per_page, sort)
            summary = store.summary(conn, online_since())
        return jsonify({
            "entries": [entry(asset) for asset in assets], "page": page, "per_page": per_page, "total": total,
            "pages": max(1, -(-total // per_page)), "summary": summary,
        })

    @app.route("/api/devices/summary")
    @login_required
    def api_device_summary() -> Any:
        """Devices in all, online and unknown, for the dashboard's cards."""
        with database.transaction() as conn:
            return jsonify(store.summary(conn, online_since()))

    @app.route("/api/devices/<int:asset_id>")
    @login_required
    def api_device(asset_id: int) -> Any:
        """One device with its addresses, services and audit log."""
        with database.transaction() as conn:
            asset = store.get_asset(conn, asset_id) if asset_id <= MAX_ID else None
            if asset is None:
                return jsonify({"error": NOT_FOUND}), 404
            store.fill_details(conn, [asset])
            audit = store.audit_for(conn, admin.target(asset))
        return jsonify({
            **entry(asset),
            "services": [asset.services[key].to_dict() for key in sorted(asset.services)],
            "audit": [item.to_dict() for item in audit],
        })

    @app.route("/api/devices/<int:asset_id>/state", methods=["POST"])
    @write_endpoint
    def api_device_state(asset_id: int) -> Any:
        """Approves ("approved"), ignores ("ignored") or takes either back
        ("unknown"): JSON {"state"}."""
        return jsonify(admin.set_state(database, asset_id, str(field("state")), actor()).to_dict())

    @app.route("/api/devices/<int:asset_id>/label", methods=["POST"])
    @write_endpoint
    def api_device_label(asset_id: int) -> Any:
        """Replaces the label: JSON {"label"}; empty clears it."""
        return jsonify(admin.set_label(database, asset_id, field("label"), actor()).to_dict())

    @app.route("/api/devices/<int:asset_id>/note", methods=["POST"])
    @write_endpoint
    def api_device_note(asset_id: int) -> Any:
        """Replaces the note: JSON {"note"}; empty clears it."""
        return jsonify(admin.set_note(database, asset_id, field("note"), actor()).to_dict())

    @app.route("/api/devices/approve-all", methods=["POST"])
    @write_endpoint
    def api_devices_approve_all() -> Any:
        """Approves every unknown device: JSON {"confirm": true}, so that
        it never happens by accident."""
        if field("confirm") is not True:
            raise ValueError("confirm must be true to approve every unknown device")
        return jsonify({"approved": admin.approve_all(database, actor())})

    @app.route("/api/devices.csv")
    @login_required
    def api_devices_csv() -> Any:
        """Every device the filters of /api/devices match, as a download."""
        try:
            filters, sort = _filters(), _choice("sort") or "last_seen"
        except BadParameter as exc:
            return jsonify({"error": str(exc)}), 400
        with database.transaction() as conn:
            assets, _ = store.list_assets(conn, filters, online_since(), limit=None, sort=sort)
        output = io.StringIO()
        write_csv(assets, output)
        return Response(output.getvalue(), content_type="text/csv; charset=utf-8", headers={
            "Content-Disposition": "attachment; filename=netsentry-devices.csv",
            "X-Content-Type-Options": "nosniff",
        })
