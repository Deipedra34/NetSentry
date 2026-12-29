"""What an analyst changes on an incident: its status and note. Shared by
the dashboard and the command line; every change is audited in the same
transaction."""

from __future__ import annotations

from datetime import datetime, timezone

from src.database import Database
from src.incidents import store
from src.incidents.models import ANALYST_STATUSES, Incident, clean_note

ACTOR_CLI = "cli"


class IncidentNotFound(LookupError):
    """No incident has this id."""


def _audited(database: Database, incident_id: int, actor: str, action: str, value: str) -> Incident:
    with database.transaction() as conn:
        incident = store.get_incident(conn, incident_id)
        if incident is None:
            raise IncidentNotFound(f"no incident {incident_id}")
        if action == "set_status":
            details = f"{incident.analyst_status} -> {value}"
            store.set_analyst_status(conn, incident_id, value)
            incident.analyst_status = value
        else:
            # the text itself stays out of the append-only log
            details = f"{len(value)} characters" if value else "cleared"
            store.set_note(conn, incident_id, value)
            incident.note = value
        store.add_audit(conn, store.IncidentAuditEntry(
            timestamp=datetime.now(timezone.utc), actor=actor, action=action, target=str(incident_id),
            details=details, result="ok",
        ))
        return incident


def set_status(database: Database, incident_id: int, status: str, actor: str) -> Incident:
    """Sets the analyst status. Raises ValueError for an unknown one."""
    if status not in ANALYST_STATUSES:
        raise ValueError(f"status must be one of {', '.join(ANALYST_STATUSES)}")
    return _audited(database, incident_id, actor, "set_status", status)


def set_note(database: Database, incident_id: int, note: object, actor: str) -> Incident:
    """Replaces the note with the cleaned text (models.clean_note())."""
    if not isinstance(note, str):
        raise ValueError("note must be text")
    return _audited(database, incident_id, actor, "set_note", clean_note(note))
