"""The dashboard's incident endpoints (registered by create_app() in
src/web.py when incidents.enabled is on)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from flask import Flask, jsonify, request

from src.auth import login_required
from src.database import Database
from src.incidents.actors import host_of
from src.incidents.models import ANALYST_STATUSES, SYSTEM_STATUSES, Incident
from src.incidents.scoring import SEVERITIES
from src.incidents.stages import STAGES
from src.incidents.store import SORTS, IncidentFilter, IncidentStore
from src.threat_intel import format_summary

DEFAULT_PAGE_SIZE = 25
MAX_PAGE_SIZE = 100
# nothing valid is longer ("net:" and an IPv6 prefix)
MAX_ACTOR_LENGTH = 80
# the largest id sqlite can store
MAX_ID = 2**63 - 1
NOT_FOUND = "There is no such incident."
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
        # "+00:00" arrives as " 00:00" when a client doesn't encode it
        moment = datetime.fromisoformat(value.replace(" ", "+") if "T" in value else value)
    except ValueError:
        raise BadParameter(f"{name} must be an ISO 8601 time") from None
    return moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment


def _filters() -> IncidentFilter:
    actor = request.args.get("actor") or None
    if actor is not None:
        actor = actor.strip()
        if len(actor) > MAX_ACTOR_LENGTH:
            raise BadParameter(f"actor must be at most {MAX_ACTOR_LENGTH} characters")
        if ":" not in actor or not actor.startswith(("ip:", "net:", "mac:", "victim:", "overflow:")):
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


def init_incidents(app: Flask, database: Database) -> None:
    """Registers the endpoints. Reading is for everyone signed in."""
    incidents = IncidentStore(database)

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
        return jsonify(_paged(events, total, page, per_page))
