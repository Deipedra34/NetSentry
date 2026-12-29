"""Incident rows in the database (the incidents, incident_events and
incident_audit tables of src/database.py).

The functions take a connection, so a caller can group several of them
into one transaction (Database.transaction()); IncidentStore wraps them
for everyone else.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime
from typing import Any, Optional, Tuple

from src.database import Database
from src.incidents.models import Incident
from src.incidents.scoring import Score

_COLUMNS = (
    "actor_key", "status", "analyst_status", "severity", "score", "score_base", "score_stages",
    "score_volume", "score_intel", "score_progression", "max_event_severity", "stages", "event_count",
    "first_event_id", "first_seen", "last_seen", "closed_at", "progressed", "pivot_from", "overflow",
    "note", "fingerprint",
)
# ?sort= value -> ORDER BY clause; never built from request text


def _values(incident: Incident) -> Tuple[Any, ...]:
    score = incident.score
    return (
        incident.actor_key, incident.status, incident.analyst_status, incident.severity, score.total,
        score.base, score.stages, score.volume, score.intel, score.progression,
        incident.max_event_severity, ",".join(incident.stages), incident.event_count,
        incident.first_event_id, incident.first_seen.isoformat(), incident.last_seen.isoformat(),
        incident.closed_at.isoformat() if incident.closed_at else None, int(incident.progressed),
        incident.pivot_from, int(incident.overflow), incident.note, incident.fingerprint,
    )


def _row(row: sqlite3.Row) -> Incident:
    return Incident(
        id=row["id"],
        actor_key=row["actor_key"],
        status=row["status"],
        analyst_status=row["analyst_status"],
        score=Score(
            base=row["score_base"], stages=row["score_stages"], volume=row["score_volume"],
            intel=row["score_intel"], progression=row["score_progression"],
        ),
        max_event_severity=row["max_event_severity"],
        stages=[stage for stage in row["stages"].split(",") if stage],
        event_count=row["event_count"],
        first_event_id=row["first_event_id"],
        first_seen=datetime.fromisoformat(row["first_seen"]),
        last_seen=datetime.fromisoformat(row["last_seen"]),
        closed_at=datetime.fromisoformat(row["closed_at"]) if row["closed_at"] else None,
        progressed=bool(row["progressed"]),
        pivot_from=row["pivot_from"],
        overflow=bool(row["overflow"]),
        note=row["note"],
    )


def insert_incident(conn: sqlite3.Connection, incident: Incident) -> Incident:
    """Writes a new incident and sets its id."""
    placeholders = ", ".join("?" for _ in _COLUMNS)
    cursor = conn.execute(
        f"INSERT INTO incidents ({', '.join(_COLUMNS)}) VALUES ({placeholders})", _values(incident)
    )
    incident.id = cursor.lastrowid
    return incident


def update_incident(conn: sqlite3.Connection, incident: Incident) -> None:
    """Writes an existing incident's current state."""
    assignments = ", ".join(f"{column} = ?" for column in _COLUMNS)
    conn.execute(f"UPDATE incidents SET {assignments} WHERE id = ?", (*_values(incident), incident.id))


def attach_event(conn: sqlite3.Connection, incident_id: int, event_id: int, stage: str) -> bool:
    """Links an event to an incident; False if it was already linked."""
    cursor = conn.execute(
        "INSERT OR IGNORE INTO incident_events (incident_id, event_id, stage) VALUES (?, ?, ?)",
        (incident_id, event_id, stage),
    )
    return cursor.rowcount == 1


def linked_count(conn: sqlite3.Connection, incident_id: int) -> int:
    row = conn.execute("SELECT COUNT(*) FROM incident_events WHERE incident_id = ?", (incident_id,)).fetchone()
    return int(row[0])


def get_incident(conn: sqlite3.Connection, incident_id: int) -> Optional[Incident]:
    row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    return _row(row) if row else None


class IncidentStore:
    """The functions above, each in its own transaction."""

    def __init__(self, database: Database) -> None:
        self.database = database

    def get(self, incident_id: int) -> Optional[Incident]:
        with self.database.transaction() as conn:
            return get_incident(conn, incident_id)
