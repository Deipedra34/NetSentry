"""The dashboard's incident endpoints (registered by create_app() in
src/web.py when incidents.enabled is on)."""

from __future__ import annotations

import logging
import secrets
from datetime import datetime, timezone
from functools import wraps
from typing import Any, Callable, Dict, List, Optional, Tuple

from flask import Flask, g, jsonify, render_template, request

from src.assets.context import device_for_actor, devices_for_events
from src.auth import CSRF_HEADER, ROLE_ADMIN, admin_required, csrf_token, login_required
from src.block_management import ACTOR_LOCAL
from src.database import Database
from src.incidents.actors import host_of
from src.incidents.analyst import IncidentNotFound, set_note, set_status
from src.incidents.models import ANALYST_STATUSES, MAX_NOTE_LENGTH, SYSTEM_STATUSES, Incident
from src.incidents.scoring import SEVERITIES
from src.incidents.stages import STAGE_LABELS, STAGES
from src.incidents.store import SORTS, IncidentFilter, IncidentStore
from src.threat_intel import format_summary
from src.web import LOCAL_CSRF_REFUSED, _is_local_request

logger = logging.getLogger("netsentry.incidents")

DEFAULT_PAGE_SIZE = 25
MAX_PAGE_SIZE = 100
# nothing valid is longer ("net:" and an IPv6 prefix)
MAX_ACTOR_LENGTH = 80
# the largest id sqlite can store
MAX_ID = 2**63 - 1
NOT_FOUND = "There is no such incident."
NETWORK_WRITE_REFUSED = (
    "Changing incidents from the dashboard needs dashboard accounts when it can be reached over the "
    "network: set auth.enabled: true and sign in as an admin (see README.md 'Incident Correlation')."
)
# parameter -> the values it may have
_CHOICES: Dict[str, Tuple[str, ...]] = {
    "status": SYSTEM_STATUSES,
    "analyst_status": ANALYST_STATUSES,
    "severity": SEVERITIES,
    "stage": STAGES,
    "sort": tuple(SORTS),
}


class BadParameter(ValueError):
    """A query parameter that can't be used; the message names it and never
    repeats its value."""


def _choice(name: str) -> Optional[str]:
    value = request.args.get(name) or None
    if value is not None and value not in _CHOICES[name]:
        raise BadParameter(f"{name} must be one of: {', '.join(_CHOICES[name])}")
    return value


def _time(name: str) -> Optional[datetime]:
    value = request.args.get(name) or None
    if value is None:
        return None
    try:
        # "+00:00" arrives as " 00:00" when a client doesn't encode it, and
        # Python 3.10 doesn't read a final "Z"
        text = value.replace(" ", "+") if "T" in value else value
        moment = datetime.fromisoformat(f"{text[:-1]}+00:00" if text.endswith("Z") else text)
    except ValueError:
        raise BadParameter(f"{name} must be an ISO 8601 time") from None
    return moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment


def _filters() -> IncidentFilter:
    actor = request.args.get("actor") or None
    if actor is not None:
        actor = actor.strip()
        if len(actor) > MAX_ACTOR_LENGTH:
            raise BadParameter(f"actor must be at most {MAX_ACTOR_LENGTH} characters")
        if ":" not in actor or not actor.startswith(("ip:", "net:", "mac:", "victim:", "segment:", "overflow:")):
            # a plain address, as a person would type it
            actor = f"ip:{actor}"
    return IncidentFilter(
        status=_choice("status"), analyst_status=_choice("analyst_status"), severity=_choice("severity"),
        stage=_choice("stage"), actor=actor, since=_time("since"), until=_time("until"),
    )


def _page() -> Tuple[int, int]:
    """(page, per_page) from ?page= (1-based) and ?per_page=, clamped."""
    page = min(max(1, request.args.get("page", default=1, type=int) or 1), 10**9)
    per_page = request.args.get("per_page", default=DEFAULT_PAGE_SIZE, type=int) or DEFAULT_PAGE_SIZE
    return page, min(max(1, per_page), MAX_PAGE_SIZE)


def _paged(entries: List[Dict[str, Any]], total: int, page: int, per_page: int) -> Dict[str, Any]:
    return {
        "entries": entries, "page": page, "per_page": per_page, "total": total,
        "pages": max(1, -(-total // per_page)),
    }


def _host(database: Database, incident: Incident) -> Optional[Dict[str, Any]]:
    """What the database already knows about the incident's host: cached
    threat intel and its active block. None for an actor that isn't one
    address. Never causes a lookup."""
    address = host_of(incident.actor_key)
    if address is None:
        return None
    intel = database.get_threat_intel(address)
    block = database.get_active_block(address)
    return {
        "address": address,
        "threat_intel": (format_summary(intel) or None) if intel is not None else None,
        "block": block.to_dict() if block is not None else None,
    }


def init_incidents(
    app: Flask, database: Database, auth_enabled: bool = False, bind_host: Optional[str] = None, devices: bool = False
) -> None:
    """Registers the endpoints. Reading is for everyone signed in; the
    analyst's changes follow the block management rules: the admin role
    and the session's CSRF token with auth on, and with auth off only
    local requests to a dashboard that only listens on localhost, with
    this app's own token. There is no endpoint that deletes an incident.
    devices: also show what the device inventory knows about an actor."""
    incidents = IncidentStore(database)
    local_csrf_token = app.config.setdefault("NETSENTRY_LOCAL_CSRF_TOKEN", secrets.token_urlsafe(32))

    def write_refusal() -> Optional[str]:
        """Why this request may not change incidents (None if it may). With
        auth on, role and CSRF are enforced by admin_required and the
        hook every POST goes through."""
        return None if auth_enabled or _is_local_request(bind_host) else NETWORK_WRITE_REFUSED

    def _actor() -> str:
        user = g.get("current_user")
        return user.username if auth_enabled and user is not None else ACTOR_LOCAL

    def write_endpoint(view: Callable[..., Any]) -> Callable[..., Any]:
        guarded = admin_required(view)

        @wraps(view)
        def wrapper(incident_id: int) -> Any:
            refusal = write_refusal()
            if refusal:
                logger.warning("A change to incident %d from the network was refused (auth is off)", incident_id)
                return jsonify({"error": refusal}), 403
            if not auth_enabled and not secrets.compare_digest(
                request.headers.get(CSRF_HEADER, "").encode(), local_csrf_token.encode()
            ):
                return jsonify({"error": LOCAL_CSRF_REFUSED}), 400
            if incident_id > MAX_ID:
                return jsonify({"error": NOT_FOUND}), 404
            try:
                return guarded(incident_id)
            except IncidentNotFound:
                return jsonify({"error": NOT_FOUND}), 404
            except ValueError as exc:
                return jsonify({"error": str(exc)}), 400

        return wrapper

    def _body() -> Dict[str, Any]:
        body = request.get_json(silent=True)
        return body if isinstance(body, dict) else {}

    @app.route("/incidents")
    @login_required
    def incidents_page() -> Any:
        """The incident list. The page loads its rows from the API."""
        return render_template(
            "incidents.html",
            refresh_interval=app.config["NETSENTRY_REFRESH_INTERVAL"],
            stage_labels=STAGE_LABELS,
            filters=[
                (name, label, [(value, value.replace("_", " ").capitalize()) for value in _CHOICES[name]])
                for name, label in (("status", "Status"), ("analyst_status", "Analyst status"),
                                    ("severity", "Severity"), ("stage", "Stage"))
            ],
        )

    @app.route("/incidents/<int:incident_id>")
    @login_required
    def incident_page(incident_id: int) -> Any:
        """One incident. The page loads its content from the API; the
        controls are there only for those allowed to use them."""
        if incident_id > MAX_ID or incidents.get(incident_id) is None:
            return NOT_FOUND, 404
        user = g.get("current_user")
        is_admin = not auth_enabled or (user is not None and user.role == ROLE_ADMIN)
        refusal = write_refusal() if is_admin else None
        can_write = is_admin and refusal is None
        return render_template(
            "incident.html",
            incident_id=incident_id,
            stage_labels=STAGE_LABELS,
            analyst_statuses=ANALYST_STATUSES,
            max_note_length=MAX_NOTE_LENGTH,
            can_write=can_write,
            write_refusal=refusal,
            page_csrf_token=(csrf_token() if auth_enabled else local_csrf_token) if can_write else None,
            blocks_page="blocks_page" in app.view_functions,
        )

    @app.route("/api/incidents")
    @login_required
    def api_incidents() -> Any:
        """Incidents, paginated with ?page= and ?per_page=, sorted with
        ?sort= and filtered with ?status=, ?analyst_status=, ?severity=,
        ?stage=, ?actor=, ?since= and ?until= (ISO times)."""
        try:
            filters, sort = _filters(), _choice("sort") or "last_seen"
        except BadParameter as exc:
            return jsonify({"error": str(exc)}), 400
        page, per_page = _page()
        items, total = incidents.list(filters, limit=per_page, offset=(page - 1) * per_page, sort=sort)
        payload = _paged([item.to_dict() for item in items], total, page, per_page)
        payload["summary"] = incidents.summary()
        return jsonify(payload)

    @app.route("/api/incidents/summary")
    @login_required
    def api_incident_summary() -> Any:
        """Open incidents in all and per severity, for the dashboard's cards."""
        return jsonify(incidents.summary())

    @app.route("/api/incidents/<int:incident_id>")
    @login_required
    def api_incident(incident_id: int) -> Any:
        """One incident with its stage timeline, linked incidents, audit
        log, and its host's cached threat intel and active block."""
        incident = incidents.get(incident_id) if incident_id <= MAX_ID else None
        if incident is None:
            return jsonify({"error": NOT_FOUND}), 404
        payload = incident.to_dict()
        payload["timeline"] = incidents.timeline(incident_id)
        payload["led_to"] = incidents.pivots(incident_id)
        payload["audit"] = [entry.to_dict() for entry in incidents.audit(incident_id)]
        payload["host"] = _host(database, incident)
        device = device_for_actor(database, incident.actor_key) if devices else None
        if device is not None:
            payload["device"] = device
        return jsonify(payload)

    @app.route("/api/incidents/<int:incident_id>/events")
    @login_required
    def api_incident_events(incident_id: int) -> Any:
        """The incident's linked events, oldest first, paginated. At most
        max_events_per_incident are linked, however many it counts."""
        if incident_id > MAX_ID or incidents.get(incident_id) is None:
            return jsonify({"error": NOT_FOUND}), 404
        page, per_page = _page()
        events, total = incidents.events(incident_id, limit=per_page, offset=(page - 1) * per_page)
        if devices:
            known = devices_for_events(database, [(e["event_type"], e["source_ip"], e["details"]) for e in events])
            events = [{**e, "device": d} if d is not None else e for e, d in zip(events, known, strict=True)]
        return jsonify(_paged(events, total, page, per_page))

    @app.route("/api/incidents/<int:incident_id>/status", methods=["POST"])
    @write_endpoint
    def api_incident_status(incident_id: int) -> Any:
        """Sets the analyst status: JSON {"status"}."""
        return jsonify(set_status(database, incident_id, str(_body().get("status") or ""), _actor()).to_dict())

    @app.route("/api/incidents/<int:incident_id>/note", methods=["POST"])
    @write_endpoint
    def api_incident_note(incident_id: int) -> Any:
        """Replaces the note: JSON {"note"}, plain text; empty clears it.
        Too long a note is refused rather than cut."""
        note = _body().get("note")
        if isinstance(note, str) and len(note) > MAX_NOTE_LENGTH:
            raise ValueError(f"note must be at most {MAX_NOTE_LENGTH} characters")
        return jsonify(set_note(database, incident_id, note, _actor()).to_dict())
