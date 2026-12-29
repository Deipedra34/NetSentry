"""Incident rows in the database (the incidents, incident_events and
incident_audit tables of src/database.py).

The functions take a connection, so a caller can group several of them
into one transaction (Database.transaction()); IncidentStore wraps them
for everyone else.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from src.database import Database
from src.incidents.models import ANALYST_STATUSES, SYSTEM_STATUSES, Incident
from src.incidents.scoring import SEVERITIES, Score
from src.incidents.stages import STAGES

_COLUMNS = (
    "actor_key", "status", "analyst_status", "severity", "score", "score_base", "score_stages",
    "score_volume", "score_intel", "score_progression", "max_event_severity", "stages", "event_count",
    "first_event_id", "first_seen", "last_seen", "closed_at", "progressed", "pivot_from", "overflow",
    "note", "fingerprint",
)
_NEXT_REVISION = "(SELECT COALESCE(MAX(revision), 0) + 1 FROM incidents)"
# what the analyst owns: the correlator never writes these to an existing row
_ANALYST_COLUMNS = ("analyst_status", "note")
# ?sort= value -> ORDER BY clause; never built from request text
SORTS: Dict[str, str] = {
    "last_seen": "last_seen DESC, id DESC",
    "first_seen": "first_seen DESC, id DESC",
    "score": "score DESC, last_seen DESC, id DESC",
    "events": "event_count DESC, id DESC",
    "id": "id DESC",
}
MAX_PAGE_SIZE = 200


@dataclass
class IncidentFilter:
    """Filters for list_incidents(); None means any."""

    status: Optional[str] = None
    analyst_status: Optional[str] = None
    severity: Optional[str] = None
    stage: Optional[str] = None
    actor: Optional[str] = None
    since: Optional[datetime] = None
    until: Optional[datetime] = None
    exclude_false_positives: bool = False


@dataclass
class IncidentAuditEntry:
    """One analyst change to an incident."""

    timestamp: datetime
    actor: str
    action: str
    target: str
    details: str
    result: str
    id: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat(),
            "actor": self.actor,
            "action": self.action,
            "target": self.target,
            "details": self.details,
            "result": self.result,
        }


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
        f"INSERT INTO incidents ({', '.join(_COLUMNS)}, revision) VALUES ({placeholders}, {_NEXT_REVISION})",
        _values(incident),
    )
    incident.id = cursor.lastrowid
    return incident


def update_incident(conn: sqlite3.Connection, incident: Incident) -> None:
    """Writes an existing incident's derived state. The analyst status and
    note are left alone: an admin may have changed them since the caller
    read the incident."""
    state = {c: v for c, v in zip(_COLUMNS, _values(incident), strict=True) if c not in _ANALYST_COLUMNS}
    assignments = ", ".join(f"{column} = ?" for column in state)
    conn.execute(
        f"UPDATE incidents SET {assignments}, revision = {_NEXT_REVISION} WHERE id = ?", (*state.values(), incident.id)
    )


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


def open_incidents(conn: sqlite3.Connection) -> List[Incident]:
    """Every open incident, oldest first (the correlator's state at start)."""
    return [_row(row) for row in conn.execute("SELECT * FROM incidents WHERE status = 'open' ORDER BY id")]


def latest_for_actor(conn: sqlite3.Connection, actor_key: str) -> Optional[Incident]:
    row = conn.execute(
        "SELECT * FROM incidents WHERE actor_key = ? ORDER BY last_seen DESC, id DESC LIMIT 1", (actor_key,)
    ).fetchone()
    return _row(row) if row else None


@dataclass
class ChangedIncidents:
    """Incidents changed after a revision, oldest change first, and the
    table's highest revision and id."""

    rows: List[Tuple[int, Incident]]
    max_revision: int
    max_id: int


def changed_after(conn: sqlite3.Connection, revision: int, limit: int) -> ChangedIncidents:
    rows = conn.execute(
        "SELECT * FROM incidents WHERE revision > ? ORDER BY revision LIMIT ?", (revision, limit)
    ).fetchall()
    top = conn.execute("SELECT COALESCE(MAX(revision), 0), COALESCE(MAX(id), 0) FROM incidents").fetchone()
    return ChangedIncidents([(row["revision"], _row(row)) for row in rows], top[0], top[1])


def recent_victims(
    conn: sqlite3.Connection, event_types: Sequence[str], limit: int
) -> List[Tuple[int, str, str, datetime]]:
    """(incident id, event type, details, time) of the newest linked events
    of event_types, newest first; overflow incidents are left out."""
    marks = ", ".join("?" for _ in event_types)
    rows = conn.execute(
        "SELECT l.incident_id, e.event_type, e.details, e.timestamp FROM incident_events l "
        "JOIN events e ON e.id = l.event_id JOIN incidents i ON i.id = l.incident_id "
        f"WHERE e.event_type IN ({marks}) AND i.overflow = 0 ORDER BY e.id DESC LIMIT ?",
        (*event_types, limit),
    )
    return [(row[0], row[1], row[2], datetime.fromisoformat(row[3])) for row in rows]


def _where(filters: IncidentFilter) -> Tuple[str, List[Any]]:
    clauses: List[str] = []
    params: List[Any] = []
    if filters.status in SYSTEM_STATUSES:
        clauses.append("status = ?")
        params.append(filters.status)
    if filters.analyst_status in ANALYST_STATUSES:
        clauses.append("analyst_status = ?")
        params.append(filters.analyst_status)
    if filters.exclude_false_positives:
        clauses.append("analyst_status != 'false_positive'")
    if filters.severity in SEVERITIES:
        clauses.append("severity = ?")
        params.append(filters.severity)
    if filters.stage in STAGES:
        clauses.append("(',' || stages || ',') LIKE ?")
        params.append(f"%,{filters.stage},%")
    if filters.actor:
        clauses.append("actor_key = ?")
        params.append(filters.actor)
    if filters.since is not None:
        clauses.append("last_seen >= ?")
        params.append(filters.since.astimezone(timezone.utc).isoformat())
    if filters.until is not None:
        clauses.append("first_seen < ?")
        params.append(filters.until.astimezone(timezone.utc).isoformat())
    return (" WHERE " + " AND ".join(clauses) if clauses else ""), params


def list_incidents(
    conn: sqlite3.Connection,
    filters: Optional[IncidentFilter] = None,
    limit: int = 50,
    offset: int = 0,
    sort: str = "last_seen",
) -> Tuple[List[Incident], int]:
    """A page of incidents matching filters and how many match in all.
    Unknown filter values are ignored, an unknown sort falls back to
    last_seen; limit is clamped to 1..MAX_PAGE_SIZE."""
    where, params = _where(filters or IncidentFilter())
    order = SORTS.get(sort, SORTS["last_seen"])
    limit = min(max(int(limit), 1), MAX_PAGE_SIZE)
    offset = max(int(offset), 0)
    rows = conn.execute(
        f"SELECT * FROM incidents{where} ORDER BY {order} LIMIT ? OFFSET ?", (*params, limit, offset)
    ).fetchall()
    total = conn.execute(f"SELECT COUNT(*) FROM incidents{where}", params).fetchone()[0]
    return [_row(row) for row in rows], int(total)


def incident_events(
    conn: sqlite3.Connection, incident_id: int, limit: int = 50, offset: int = 0
) -> Tuple[List[Dict[str, Any]], int]:
    """A page of an incident's linked events, oldest first, with each
    event's stage, and how many are linked in all."""
    limit = min(max(int(limit), 1), MAX_PAGE_SIZE)
    rows = conn.execute(
        "SELECT e.id, e.timestamp, e.source_ip, e.event_type, e.details, l.stage FROM incident_events l "
        "JOIN events e ON e.id = l.event_id WHERE l.incident_id = ? ORDER BY e.id LIMIT ? OFFSET ?",
        (incident_id, limit, max(int(offset), 0)),
    ).fetchall()
    events = [
        {key: row[key] for key in ("id", "timestamp", "source_ip", "event_type", "details", "stage")}
        for row in rows
    ]
    return events, linked_count(conn, incident_id)


def pivots_into(conn: sqlite3.Connection, incident_id: int) -> List[int]:
    """Ids of incidents linked to this one as pivots from it."""
    rows = conn.execute("SELECT id FROM incidents WHERE pivot_from = ? ORDER BY id", (incident_id,))
    return [row[0] for row in rows]


def stage_timeline(conn: sqlite3.Connection, incident_id: int) -> List[Dict[str, Any]]:
    """Per stage: first and last event time and how many linked events,
    earliest stage first."""
    rows = conn.execute(
        "SELECT l.stage, MIN(e.timestamp) AS first, MAX(e.timestamp) AS last, COUNT(*) AS n "
        "FROM incident_events l JOIN events e ON e.id = l.event_id WHERE l.incident_id = ? "
        "GROUP BY l.stage ORDER BY first",
        (incident_id,),
    ).fetchall()
    return [{"stage": row["stage"], "first": row["first"], "last": row["last"], "events": row["n"]} for row in rows]


def close_incident(conn: sqlite3.Connection, incident_id: int, closed_at: datetime) -> bool:
    """Marks an open incident closed; False if it wasn't open."""
    cursor = conn.execute(
        f"UPDATE incidents SET status = 'closed', closed_at = ?, revision = {_NEXT_REVISION} "
        "WHERE id = ? AND status = 'open'",
        (closed_at.isoformat(), incident_id),
    )
    return cursor.rowcount == 1


def prune_closed(conn: sqlite3.Connection, before: datetime) -> int:
    """Deletes incidents closed before `before`, with their links and audit
    entries; returns how many incidents. Events are never touched."""
    ids = [row[0] for row in conn.execute(
        "SELECT id FROM incidents WHERE status = 'closed' AND closed_at < ?", (before.isoformat(),)
    )]
    for start in range(0, len(ids), 500):
        chunk = ids[start:start + 500]
        marks = ", ".join("?" for _ in chunk)
        conn.execute(f"DELETE FROM incident_events WHERE incident_id IN ({marks})", chunk)
        conn.execute(f"DELETE FROM incident_audit WHERE target IN ({marks})", [str(i) for i in chunk])
        conn.execute(f"UPDATE incidents SET pivot_from = NULL WHERE pivot_from IN ({marks})", chunk)
        conn.execute(f"DELETE FROM incidents WHERE id IN ({marks})", chunk)
    return len(ids)


def set_analyst_status(conn: sqlite3.Connection, incident_id: int, status: str) -> bool:
    if status not in ANALYST_STATUSES:
        raise ValueError(f"unknown analyst status {status!r}")
    cursor = conn.execute(
        f"UPDATE incidents SET analyst_status = ?, revision = {_NEXT_REVISION} WHERE id = ?", (status, incident_id)
    )
    return cursor.rowcount == 1


def set_note(conn: sqlite3.Connection, incident_id: int, note: str) -> bool:
    """Stores an already cleaned note (models.clean_note())."""
    cursor = conn.execute(
        f"UPDATE incidents SET note = ?, revision = {_NEXT_REVISION} WHERE id = ?", (note, incident_id)
    )
    return cursor.rowcount == 1


def add_audit(conn: sqlite3.Connection, entry: IncidentAuditEntry) -> IncidentAuditEntry:
    cursor = conn.execute(
        "INSERT INTO incident_audit (timestamp, actor, action, target, details, result) VALUES (?, ?, ?, ?, ?, ?)",
        (entry.timestamp.isoformat(), entry.actor, entry.action, entry.target, entry.details, entry.result),
    )
    entry.id = cursor.lastrowid
    return entry


def audit_for(conn: sqlite3.Connection, incident_id: int, limit: int = 100) -> List[IncidentAuditEntry]:
    """An incident's audit entries, newest first."""
    rows = conn.execute(
        "SELECT * FROM incident_audit WHERE target = ? ORDER BY id DESC LIMIT ?", (str(incident_id), limit)
    ).fetchall()
    return [
        IncidentAuditEntry(
            id=row["id"], timestamp=datetime.fromisoformat(row["timestamp"]), actor=row["actor"],
            action=row["action"], target=row["target"], details=row["details"], result=row["result"],
        )
        for row in rows
    ]


def summary_counts(conn: sqlite3.Connection) -> Dict[str, int]:
    """Open incidents in all and per severity, for the summary cards."""
    counts = {"open": 0, **{severity: 0 for severity in SEVERITIES}}
    for row in conn.execute("SELECT severity, COUNT(*) FROM incidents WHERE status = 'open' GROUP BY severity"):
        counts["open"] += row[1]
        if row[0] in counts:
            counts[row[0]] = row[1]
    return counts


def delete_all(conn: sqlite3.Connection) -> None:
    """Removes every incident and link (a rebuild's first step). The audit
    log is kept."""
    conn.execute("DELETE FROM incident_events")
    conn.execute("DELETE FROM incidents")


class IncidentStore:
    """The functions above, each in its own transaction."""

    def __init__(self, database: Database) -> None:
        self.database = database

    def get(self, incident_id: int) -> Optional[Incident]:
        with self.database.transaction() as conn:
            return get_incident(conn, incident_id)

    def list(self, filters: Optional[IncidentFilter] = None, limit: int = 50, offset: int = 0,
             sort: str = "last_seen") -> Tuple[List[Incident], int]:
        with self.database.transaction() as conn:
            return list_incidents(conn, filters, limit, offset, sort)

    def events(self, incident_id: int, limit: int = 50, offset: int = 0) -> Tuple[List[Dict[str, Any]], int]:
        with self.database.transaction() as conn:
            return incident_events(conn, incident_id, limit, offset)

    def timeline(self, incident_id: int) -> List[Dict[str, Any]]:
        with self.database.transaction() as conn:
            return stage_timeline(conn, incident_id)

    def pivots(self, incident_id: int) -> List[int]:
        with self.database.transaction() as conn:
            return pivots_into(conn, incident_id)

    def audit(self, incident_id: int, limit: int = 100) -> List[IncidentAuditEntry]:
        with self.database.transaction() as conn:
            return audit_for(conn, incident_id, limit)

    def summary(self) -> Dict[str, int]:
        with self.database.transaction() as conn:
            return summary_counts(conn)
