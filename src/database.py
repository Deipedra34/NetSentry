"""Sqlite storage for the events our detectors raise.

Just one table, events, holds everything. Database wraps it with a lock
because the sniffer thread writes to it while the Flask thread is reading
from it at the same time -- without the lock we'd get weird sqlite errors
under load (learned this the hard way while testing).
"""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from src.addresses import canonical_or_raw


@dataclass
class Event:
    """One alert. event_type is the short code like "PORT_SCAN", source_ip is
    who triggered it, details is the human-readable blurb, timestamp defaults
    to right now (UTC) if you don't pass one. id stays None until it's
    actually been written to the db.
    """

    event_type: str
    source_ip: str
    details: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    id: Optional[int] = None
    # the remote end of the activity, for detectors where that's the
    # interesting address (e.g. where data is being exfiltrated to) --
    # in-memory only, so threat intel can look it up too; it isn't stored,
    # the details string already names it
    destination_ip: Optional[str] = None
    # a plugin event's severity (src/plugins/) or a new device's, in-memory
    # only like destination_ip; None for other built-in events, whose level
    # comes from EVENT_SEVERITY in src/notifications.py
    severity: Optional[str] = None
    # a new device's MAC address and vendor (src/assets/events.py) as fields
    # of their own for the SIEM outputs; in-memory only, the details have both
    mac: Optional[str] = None
    vendor: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """for jsonify() basically, converts to plain dict"""
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat(),
            "source_ip": self.source_ip,
            "event_type": self.event_type,
            "details": self.details,
        }


@dataclass
class BlockedIP:
    """One currently-active firewall block, applied by AutoBlocker (see
    src/auto_block.py) or by hand (src/block_management.py). expires_at is
    None for a permanent block. Row is deleted once the block is lifted --
    this table only ever holds *currently* blocked IPs; lifted blocks move
    to the block_history table.

    source_ip is the blocked address, or for a manual block possibly a CIDR
    range. source is "auto" or "manual"; created_by the username (or
    "local" / "cli") behind a manual block; dry_run marks a manual block
    recorded while auto_block.dry_run was on, so never applied at the
    firewall.
    """

    source_ip: str
    event_type: str
    rule_identifier: str
    blocked_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: Optional[datetime] = None
    id: Optional[int] = None
    source: str = "auto"
    created_by: Optional[str] = None
    reason: str = ""
    dry_run: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """for jsonify() basically, converts to plain dict"""
        return {
            "id": self.id,
            "source_ip": self.source_ip,
            "event_type": self.event_type,
            "blocked_at": self.blocked_at.isoformat(),
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "source": self.source,
            "created_by": self.created_by,
            "reason": self.reason,
            "dry_run": self.dry_run,
        }


@dataclass
class ThreatIntelResult:
    """One cached AbuseIPDB/VirusTotal lookup for a source IP (see
    src/threat_intel.py). A service's fields stay None if it wasn't queried
    or its lookup failed. raw_response_summary is a small JSON blob of the
    parsed fields, not the full API responses.
    """

    source_ip: str
    checked_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    abuseipdb_score: Optional[int] = None
    abuseipdb_reports: Optional[int] = None
    virustotal_malicious_count: Optional[int] = None
    virustotal_total_engines: Optional[int] = None
    raw_response_summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """for jsonify() basically, converts to plain dict"""
        return {
            "source_ip": self.source_ip,
            "checked_at": self.checked_at.isoformat(),
            "abuseipdb_score": self.abuseipdb_score,
            "abuseipdb_reports": self.abuseipdb_reports,
            "virustotal_malicious_count": self.virustotal_malicious_count,
            "virustotal_total_engines": self.virustotal_total_engines,
        }


@dataclass
class User:
    """One dashboard account (see src/auth.py). password_hash is only ever
    a werkzeug hash string, never a plaintext password, and is left out of
    repr() and to_dict() so it can't end up in a log line or API response.
    username is unique case-insensitively ("Alice" and "alice" are the same
    account). role is "admin" or "viewer"."""

    username: str
    password_hash: str = field(repr=False)
    role: str
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_login_at: Optional[datetime] = None
    disabled: bool = False
    id: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        """for jsonify() basically, converts to plain dict (no password hash)"""
        return {
            "id": self.id,
            "username": self.username,
            "role": self.role,
            "created_at": self.created_at.isoformat(),
            "last_login_at": self.last_login_at.isoformat() if self.last_login_at else None,
            "disabled": self.disabled,
        }


@dataclass
class AuditEntry:
    """One block management audit log entry (see src/block_management.py):
    who did what to which IP or range, and how it went. action is "block",
    "unblock" or "change_duration"; result is "success", "dry_run",
    "refused" (a safety or validation rule said no -- details names it) or
    "failed" (the firewall command failed). actor is a dashboard username,
    "local" (the desktop app / auth-less localhost dashboard) or "cli".
    Entries are append-only: nothing updates or deletes one, apart from
    pruning entries older than block_management.audit_keep_days."""

    actor: str
    action: str
    target: str
    result: str
    details: str = ""
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    id: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        """for jsonify() basically, converts to plain dict"""
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat(),
            "actor": self.actor,
            "action": self.action,
            "target": self.target,
            "details": self.details,
            "result": self.result,
        }


@dataclass
class BlockHistoryEntry:
    """A block that has been lifted: the blocked_ips row it was, plus how
    it ended. outcome is "expired" (lifted by the expiry check) or
    "unblocked" (removed by hand); removed_by is who removed it ("auto" for
    an expiry)."""

    source_ip: str
    source: str
    event_type: str
    blocked_at: datetime
    expires_at: Optional[datetime]
    removed_at: datetime
    outcome: str
    removed_by: str
    created_by: Optional[str] = None
    reason: str = ""
    dry_run: bool = False
    id: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        """for jsonify() basically, converts to plain dict"""
        return {
            "id": self.id,
            "source_ip": self.source_ip,
            "source": self.source,
            "event_type": self.event_type,
            "reason": self.reason,
            "created_by": self.created_by,
            "blocked_at": self.blocked_at.isoformat(),
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "removed_at": self.removed_at.isoformat(),
            "outcome": self.outcome,
            "removed_by": self.removed_by,
            "dry_run": self.dry_run,
        }


_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    event_type TEXT NOT NULL,
    details TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events (timestamp);
CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events (source_ip);

CREATE TABLE IF NOT EXISTS blocked_ips (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_ip TEXT NOT NULL,
    blocked_at TEXT NOT NULL,
    expires_at TEXT,
    event_type TEXT NOT NULL,
    rule_identifier TEXT NOT NULL,
    -- added for manual blocks; Database._migrate() adds them to databases
    -- created by older versions, which CREATE ... IF NOT EXISTS can't
    source TEXT NOT NULL DEFAULT 'auto',
    created_by TEXT,
    reason TEXT NOT NULL DEFAULT '',
    dry_run INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_blocked_ips_source_ip ON blocked_ips (source_ip);
CREATE INDEX IF NOT EXISTS idx_blocked_ips_expires_at ON blocked_ips (expires_at);

CREATE TABLE IF NOT EXISTS threat_intel_cache (
    source_ip TEXT PRIMARY KEY,
    checked_at TEXT NOT NULL,
    abuseipdb_score INTEGER,
    abuseipdb_reports INTEGER,
    virustotal_malicious_count INTEGER,
    virustotal_total_engines INTEGER,
    raw_response_summary TEXT NOT NULL DEFAULT ''
);

-- dashboard accounts (src/auth.py). CREATE ... IF NOT EXISTS, like every
-- table here, so opening a database from an older version just adds it
-- and leaves the existing tables alone
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'viewer')),
    created_at TEXT NOT NULL,
    last_login_at TEXT,
    disabled INTEGER NOT NULL DEFAULT 0
);

-- block management audit log (src/block_management.py), append-only
CREATE TABLE IF NOT EXISTS block_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_block_audit_timestamp ON block_audit (timestamp);

-- blocks that have been lifted (blocked_ips only holds active ones)
CREATE TABLE IF NOT EXISTS block_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_ip TEXT NOT NULL,
    source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_by TEXT,
    blocked_at TEXT NOT NULL,
    expires_at TEXT,
    removed_at TEXT NOT NULL,
    outcome TEXT NOT NULL,
    removed_by TEXT NOT NULL,
    dry_run INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_block_history_removed_at ON block_history (removed_at);

-- incidents (src/incidents/): derived from events, which they never
-- change; --rebuild-incidents recomputes them. New tables only, so an
-- existing database just gains them
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_key TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('open', 'closed')),
    analyst_status TEXT NOT NULL DEFAULT 'new'
        CHECK (analyst_status IN ('new', 'acknowledged', 'resolved', 'false_positive')),
    severity TEXT NOT NULL,
    score INTEGER NOT NULL DEFAULT 0,
    score_base INTEGER NOT NULL DEFAULT 0,
    score_stages INTEGER NOT NULL DEFAULT 0,
    score_volume INTEGER NOT NULL DEFAULT 0,
    score_intel INTEGER NOT NULL DEFAULT 0,
    score_progression INTEGER NOT NULL DEFAULT 0,
    max_event_severity TEXT NOT NULL,
    -- comma-separated, in the order first seen
    stages TEXT NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 0,
    first_event_id INTEGER NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    closed_at TEXT,
    progressed INTEGER NOT NULL DEFAULT 0,
    pivot_from INTEGER,
    overflow INTEGER NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT '',
    fingerprint TEXT NOT NULL,
    -- goes up with every change to any incident, so a reader (the live
    -- stream) can ask for what changed since it last looked
    revision INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_incidents_actor_key ON incidents (actor_key);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (status);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents (severity);
CREATE INDEX IF NOT EXISTS idx_incidents_last_seen ON incidents (last_seen);
CREATE INDEX IF NOT EXISTS idx_incidents_revision ON incidents (revision);

CREATE TABLE IF NOT EXISTS incident_events (
    incident_id INTEGER NOT NULL,
    event_id INTEGER NOT NULL,
    stage TEXT NOT NULL,
    PRIMARY KEY (incident_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_incident_events_event_id ON incident_events (event_id);

-- analyst changes to incidents, append-only like block_audit
CREATE TABLE IF NOT EXISTS incident_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incident_audit_target ON incident_audit (target);

-- which process may correlate into this database (one at a time)
CREATE TABLE IF NOT EXISTS incident_lease (
    name TEXT PRIMARY KEY,
    holder TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

-- the device inventory (src/assets/): built from packets, not events, so
-- it can't be rebuilt from the tables above
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    segment TEXT NOT NULL,
    mac TEXT NOT NULL,
    randomized INTEGER NOT NULL DEFAULT 0,
    vendor TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'unknown' CHECK (state IN ('unknown', 'approved', 'ignored')),
    approved_by TEXT,
    label TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    is_gateway INTEGER NOT NULL DEFAULT 0,
    is_dhcp_server INTEGER NOT NULL DEFAULT 0,
    is_dns_server INTEGER NOT NULL DEFAULT 0,
    os_hint TEXT,
    os_confidence TEXT,
    os_signature TEXT,
    hostname TEXT,
    vendor_class TEXT,
    stale INTEGER NOT NULL DEFAULT 0,
    -- whether its one NEW_DEVICE event was raised
    announced INTEGER NOT NULL DEFAULT 0,
    UNIQUE (segment, mac)
);
CREATE INDEX IF NOT EXISTS idx_assets_mac ON assets (mac);
CREATE INDEX IF NOT EXISTS idx_assets_state ON assets (state);
CREATE INDEX IF NOT EXISTS idx_assets_last_seen ON assets (last_seen);

CREATE TABLE IF NOT EXISTS asset_addresses (
    asset_id INTEGER NOT NULL,
    ip TEXT NOT NULL,
    source TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    conflict INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (asset_id, ip)
);
CREATE INDEX IF NOT EXISTS idx_asset_addresses_ip ON asset_addresses (ip);

CREATE TABLE IF NOT EXISTS asset_services (
    asset_id INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    port INTEGER NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (asset_id, protocol, port)
);

-- when learning started on each segment
CREATE TABLE IF NOT EXISTS asset_segments (
    segment TEXT PRIMARY KEY,
    first_seen TEXT NOT NULL
);

-- which process may write the inventory (one at a time)
CREATE TABLE IF NOT EXISTS asset_lease (
    name TEXT PRIMARY KEY,
    holder TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

-- state, label and note changes, append-only
CREATE TABLE IF NOT EXISTS asset_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_asset_audit_target ON asset_audit (target);
"""

_USER_COLUMNS = "id, username, password_hash, role, created_at, last_login_at, disabled"

_BLOCKED_IP_COLUMNS = (
    "id, source_ip, blocked_at, expires_at, event_type, rule_identifier, "
    "source, created_by, reason, dry_run"
)

# columns later versions added to an existing table: (table, column, DDL).
# Defaults keep rows written by older versions valid -- an old block is an
# automatic, applied one.
_ADDED_COLUMNS = (
    ("blocked_ips", "source", "TEXT NOT NULL DEFAULT 'auto'"),
    ("blocked_ips", "created_by", "TEXT"),
    ("blocked_ips", "reason", "TEXT NOT NULL DEFAULT ''"),
    ("blocked_ips", "dry_run", "INTEGER NOT NULL DEFAULT 0"),
)

_THREAT_INTEL_COLUMNS = (
    "source_ip, checked_at, abuseipdb_score, abuseipdb_reports, "
    "virustotal_malicious_count, virustotal_total_engines, raw_response_summary"
)


def _row_to_blocked_ip(row: sqlite3.Row) -> BlockedIP:
    return BlockedIP(
        id=row["id"],
        source_ip=row["source_ip"],
        blocked_at=datetime.fromisoformat(row["blocked_at"]),
        expires_at=datetime.fromisoformat(row["expires_at"]) if row["expires_at"] else None,
        event_type=row["event_type"],
        rule_identifier=row["rule_identifier"],
        source=row["source"],
        created_by=row["created_by"],
        reason=row["reason"],
        dry_run=bool(row["dry_run"]),
    )


def _row_to_threat_intel(row: sqlite3.Row) -> ThreatIntelResult:
    return ThreatIntelResult(
        source_ip=row["source_ip"],
        checked_at=datetime.fromisoformat(row["checked_at"]),
        abuseipdb_score=row["abuseipdb_score"],
        abuseipdb_reports=row["abuseipdb_reports"],
        virustotal_malicious_count=row["virustotal_malicious_count"],
        virustotal_total_engines=row["virustotal_total_engines"],
        raw_response_summary=row["raw_response_summary"],
    )


@dataclass
class EventBatch:
    """Events read for the live stream (src/live_stream/): each with its
    cached threat intel lookup (or None), oldest first, plus the events
    table's highest id at the time of the read (0 for an empty table)."""

    rows: List[Tuple[Event, Optional[ThreatIntelResult]]]
    max_id: int

    @property
    def last_id(self) -> Optional[int]:
        """The id of the newest event in the batch, None if it's empty."""
        return self.rows[-1][0].id if self.rows else None


# The live stream's tail query: one statement that returns the events in an
# id range (bounded, always returned oldest first) joined with their threat
# intel, plus the table's current maximum id -- the outer LEFT JOIN keeps
# one row with NULL event columns when nothing is new, so max_id always
# comes back. {order} picks which end of the range the LIMIT keeps: ASC the
# oldest events (the poller's tail), DESC the newest (a client's replay).
_TAIL_TEMPLATE = (
    "SELECT m.max_id AS max_id, e.id AS id, e.timestamp AS timestamp, "
    "e.source_ip AS source_ip, e.event_type AS event_type, e.details AS details, "
    "t.source_ip AS ti_source_ip, t.checked_at AS ti_checked_at, "
    "t.abuseipdb_score AS ti_abuseipdb_score, t.abuseipdb_reports AS ti_abuseipdb_reports, "
    "t.virustotal_malicious_count AS ti_virustotal_malicious_count, "
    "t.virustotal_total_engines AS ti_virustotal_total_engines, "
    "t.raw_response_summary AS ti_raw_response_summary "
    "FROM (SELECT COALESCE(MAX(id), 0) AS max_id FROM events) AS m "
    "LEFT JOIN (SELECT id, timestamp, source_ip, event_type, details FROM events "
    "WHERE id > ? AND id <= ? ORDER BY id {order} LIMIT ?) AS e ON 1 = 1 "
    "LEFT JOIN threat_intel_cache AS t ON t.source_ip = e.source_ip "
    "ORDER BY e.id"
)
_TAIL_QUERY = _TAIL_TEMPLATE.format(order="ASC")
_LATEST_QUERY = _TAIL_TEMPLATE.format(order="DESC")
_TYPE_COUNTS_BETWEEN_QUERY = (
    "SELECT event_type, COUNT(*) AS c FROM events WHERE id > ? AND id <= ? GROUP BY event_type"
)
# no upper bound: larger than any SQLite integer primary key can be
_MAX_EVENT_ID = 2**63 - 1


def _row_to_tail_entry(row: sqlite3.Row) -> Tuple[Event, Optional[ThreatIntelResult]]:
    event = Event(
        id=row["id"],
        timestamp=datetime.fromisoformat(row["timestamp"]),
        source_ip=row["source_ip"],
        event_type=row["event_type"],
        details=row["details"],
    )
    intel = None
    if row["ti_source_ip"] is not None:
        intel = ThreatIntelResult(
            source_ip=row["ti_source_ip"],
            checked_at=datetime.fromisoformat(row["ti_checked_at"]),
            abuseipdb_score=row["ti_abuseipdb_score"],
            abuseipdb_reports=row["ti_abuseipdb_reports"],
            virustotal_malicious_count=row["ti_virustotal_malicious_count"],
            virustotal_total_engines=row["ti_virustotal_total_engines"],
            raw_response_summary=row["ti_raw_response_summary"],
        )
    return event, intel


def query_events_after(
    conn: sqlite3.Connection, after_id: int, limit: int, up_to_id: Optional[int] = None
) -> EventBatch:
    """At most limit events with an id greater than after_id (and at most
    up_to_id, when given), oldest first, plus the table's maximum id. Takes
    a connection so the live stream can run it on its own short-lived
    read-only connection; Database.events_after() runs it on the shared one."""
    upper = _MAX_EVENT_ID if up_to_id is None else up_to_id
    return _run_tail(conn, _TAIL_QUERY, after_id, upper, limit)


def query_latest_events(
    conn: sqlite3.Connection, up_to_id: int, limit: int, after_id: int = 0
) -> EventBatch:
    """The newest limit events with an id greater than after_id and at most
    up_to_id, returned oldest first, plus the table's maximum id -- what a
    newly connected live stream client replays first."""
    return _run_tail(conn, _LATEST_QUERY, after_id, up_to_id, limit)


def _run_tail(conn: sqlite3.Connection, query: str, after_id: int, up_to_id: int, limit: int) -> EventBatch:
    cursor = conn.cursor()
    cursor.row_factory = sqlite3.Row
    rows = cursor.execute(query, (after_id, up_to_id, max(0, limit))).fetchall()
    max_id = int(rows[0]["max_id"]) if rows else 0
    return EventBatch([_row_to_tail_entry(row) for row in rows if row["id"] is not None], max_id)


def query_type_counts_between(conn: sqlite3.Connection, after_id: int, up_to_id: int) -> Dict[str, int]:
    """Events per type with an id greater than after_id and at most
    up_to_id -- how the live stream summarizes events it doesn't send one
    by one (a backlog after a flood, or a long gap on reconnect)."""
    rows = conn.execute(_TYPE_COUNTS_BETWEEN_QUERY, (after_id, up_to_id)).fetchall()
    return {str(row[0]): int(row[1]) for row in rows}


def _row_to_audit_entry(row: sqlite3.Row) -> AuditEntry:
    return AuditEntry(
        id=row["id"],
        timestamp=datetime.fromisoformat(row["timestamp"]),
        actor=row["actor"],
        action=row["action"],
        target=row["target"],
        details=row["details"],
        result=row["result"],
    )


def _row_to_history(row: sqlite3.Row) -> BlockHistoryEntry:
    return BlockHistoryEntry(
        id=row["id"],
        source_ip=row["source_ip"],
        source=row["source"],
        event_type=row["event_type"],
        reason=row["reason"],
        created_by=row["created_by"],
        blocked_at=datetime.fromisoformat(row["blocked_at"]),
        expires_at=datetime.fromisoformat(row["expires_at"]) if row["expires_at"] else None,
        removed_at=datetime.fromisoformat(row["removed_at"]),
        outcome=row["outcome"],
        removed_by=row["removed_by"],
        dry_run=bool(row["dry_run"]),
    )


def _audit_filter(action: Optional[str], actor: Optional[str]) -> Tuple[str, List[Any]]:
    """WHERE clause (possibly empty) and params for the audit log filters."""
    clauses: List[str] = []
    params: List[Any] = []
    if action:
        clauses.append("action = ?")
        params.append(action)
    if actor:
        clauses.append("actor = ?")
        params.append(actor)
    return (" WHERE " + " AND ".join(clauses) if clauses else ""), params


def _row_to_user(row: sqlite3.Row) -> User:
    return User(
        id=row["id"],
        username=row["username"],
        password_hash=row["password_hash"],
        role=row["role"],
        created_at=datetime.fromisoformat(row["created_at"]),
        last_login_at=datetime.fromisoformat(row["last_login_at"]) if row["last_login_at"] else None,
        disabled=bool(row["disabled"]),
    )


class Database:
    """Thread-safe-ish sqlite wrapper for reading/writing events."""

    def __init__(self, path: str | Path = "netsentry.db") -> None:
        # opens the db, creating the file + schema if it's not there yet.
        # pass ":memory:" for an in-memory db, useful in the tests so we don't
        # leave netsentry.db files scattered everywhere after a test run
        self.path = str(path)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._migrate()
            self._conn.commit()

    def _migrate(self) -> None:
        """Adds _ADDED_COLUMNS that an existing table (from an older
        version) doesn't have yet. Safe to run on every start: a column
        that's already there is left alone. Called with the lock held."""
        for table, column, ddl in _ADDED_COLUMNS:
            existing = {row["name"] for row in self._conn.execute(f"PRAGMA table_info({table})")}
            if column not in existing:
                self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")

    def log_event(self, event: Event) -> Event:
        """Saves the event, sets its id from the new row and hands back the
        same object (mutated in place, not a copy). The source IP is stored
        in canonical form (src/addresses.py), so one IPv6 address is always
        one string however it was written; anything else is stored as is."""
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO events (timestamp, source_ip, event_type, details) "
                "VALUES (?, ?, ?, ?)",
                (event.timestamp.isoformat(), canonical_or_raw(event.source_ip), event.event_type, event.details),
            )
            self._conn.commit()
            event.id = cursor.lastrowid
        return event

    def update_event_details(self, event_id: int, details: str) -> None:
        """Rewrites an already-logged event's details -- used to attach
        threat intel results after the event was first written."""
        with self._lock:
            self._conn.execute("UPDATE events SET details = ? WHERE id = ?", (details, event_id))
            self._conn.commit()

    def get_events(
        self,
        limit: int = 100,
        event_type: Optional[str] = None,
        source_ip: Optional[str] = None,
    ) -> List[Event]:
        """Grabs events newest-first, optionally filtered by type and/or
        source ip (in any spelling: it's matched in canonical form). limit
        caps how many rows come back."""
        query = "SELECT id, timestamp, source_ip, event_type, details FROM events"
        clauses: List[str] = []
        params: List[Any] = []
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if source_ip:
            clauses.append("source_ip = ?")
            params.append(canonical_or_raw(source_ip))
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        with self._lock:
            rows = self._conn.execute(query, params).fetchall()

        return [
            Event(
                id=row["id"],
                timestamp=datetime.fromisoformat(row["timestamp"]),
                source_ip=row["source_ip"],
                event_type=row["event_type"],
                details=row["details"],
            )
            for row in rows
        ]

    def events_after(self, after_id: int, limit: int, up_to_id: Optional[int] = None) -> EventBatch:
        """query_events_after() on this database's own connection -- for an
        in-memory database, which no second connection can open."""
        with self._lock:
            return query_events_after(self._conn, after_id, limit, up_to_id)

    def latest_events(self, up_to_id: int, limit: int, after_id: int = 0) -> EventBatch:
        """query_latest_events() on this database's own connection."""
        with self._lock:
            return query_latest_events(self._conn, up_to_id, limit, after_id)

    def event_type_counts_between(self, after_id: int, up_to_id: int) -> Dict[str, int]:
        """query_type_counts_between() on this database's own connection."""
        with self._lock:
            return query_type_counts_between(self._conn, after_id, up_to_id)

    def count_events(self) -> int:
        """total row count, used for the stats endpoint"""
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS c FROM events").fetchone()
        return int(row["c"])

    def event_type_counts(
        self, since: Optional[datetime] = None, until: Optional[datetime] = None
    ) -> Dict[str, int]:
        """counts per event_type, e.g. {"PORT_SCAN": 12, "SYN_FLOOD": 3}.
        Pass since to only count events at or after that (UTC) time, and
        until to only count events before that (UTC) time."""
        query = "SELECT event_type, COUNT(*) AS c FROM events"
        clauses: List[str] = []
        params: List[Any] = []
        # timestamps are stored as UTC isoformat strings, so plain string
        # comparison sorts them correctly
        if since is not None:
            clauses.append("timestamp >= ?")
            params.append(since.isoformat())
        if until is not None:
            clauses.append("timestamp < ?")
            params.append(until.isoformat())
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " GROUP BY event_type"
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return {row["event_type"]: row["c"] for row in rows}

    def count_distinct_sources(self, since: datetime, until: datetime) -> int:
        """How many different source IPs raised events in [since, until)."""
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(DISTINCT source_ip) AS c FROM events "
                "WHERE timestamp >= ? AND timestamp < ?",
                (since.isoformat(), until.isoformat()),
            ).fetchone()
        return int(row["c"])

    def top_source_ips(
        self, since: datetime, until: datetime, limit: int
    ) -> List[Tuple[str, int, Dict[str, int]]]:
        """The `limit` source IPs with the most events in [since, until), as
        (source_ip, event count, {event_type: count}), busiest first (ties
        broken by IP so the order is stable). For reports."""
        window = (since.isoformat(), until.isoformat())
        with self._lock:
            top = self._conn.execute(
                "SELECT source_ip, COUNT(*) AS c FROM events "
                "WHERE timestamp >= ? AND timestamp < ? "
                "GROUP BY source_ip ORDER BY c DESC, source_ip LIMIT ?",
                (*window, limit),
            ).fetchall()
            if not top:
                return []
            placeholders = ", ".join("?" for _ in top)
            breakdown = self._conn.execute(
                "SELECT source_ip, event_type, COUNT(*) AS c FROM events "
                "WHERE timestamp >= ? AND timestamp < ? "
                f"AND source_ip IN ({placeholders}) GROUP BY source_ip, event_type",
                (*window, *(row["source_ip"] for row in top)),
            ).fetchall()
        types: Dict[str, Dict[str, int]] = {}
        for row in breakdown:
            types.setdefault(row["source_ip"], {})[row["event_type"]] = row["c"]
        return [(row["source_ip"], row["c"], types.get(row["source_ip"], {})) for row in top]

    def get_notable_events(
        self, since: datetime, until: datetime, priority_types: List[str], limit: int
    ) -> List[Event]:
        """Up to `limit` events in [since, until): those whose type is in
        priority_types first, then the rest, newest first within each. For
        reports."""
        placeholders = ", ".join("?" for _ in priority_types) or "NULL"
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, timestamp, source_ip, event_type, details FROM events "
                "WHERE timestamp >= ? AND timestamp < ? "
                f"ORDER BY CASE WHEN event_type IN ({placeholders}) THEN 0 ELSE 1 END, "
                "timestamp DESC, id DESC LIMIT ?",
                (since.isoformat(), until.isoformat(), *priority_types, limit),
            ).fetchall()
        return [
            Event(
                id=row["id"],
                timestamp=datetime.fromisoformat(row["timestamp"]),
                source_ip=row["source_ip"],
                event_type=row["event_type"],
                details=row["details"],
            )
            for row in rows
        ]

    def get_event_details_containing(self, since: datetime, until: datetime, text: str) -> List[str]:
        """The details of every event in [since, until) whose details
        contain `text` (e.g. an enrichment tag like "[GeoIP"). For reports."""
        pattern = "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        with self._lock:
            rows = self._conn.execute(
                "SELECT details FROM events WHERE timestamp >= ? AND timestamp < ? "
                "AND details LIKE ? ESCAPE '\\'",
                (since.isoformat(), until.isoformat(), pattern),
            ).fetchall()
        return [row["details"] for row in rows]

    def get_event_times_since(
        self, since: datetime, until: Optional[datetime] = None
    ) -> List[Tuple[datetime, str]]:
        """(timestamp, event_type) for every event at or after since (and
        before until, if given), oldest first -- just the two columns the
        dashboard's and reports' timeline charts need."""
        query = "SELECT timestamp, event_type FROM events WHERE timestamp >= ?"
        params: List[Any] = [since.isoformat()]
        if until is not None:
            query += " AND timestamp < ?"
            params.append(until.isoformat())
        with self._lock:
            rows = self._conn.execute(query + " ORDER BY timestamp", params).fetchall()
        return [(datetime.fromisoformat(row["timestamp"]), row["event_type"]) for row in rows]

    def add_blocked_ip(self, blocked: BlockedIP) -> BlockedIP:
        """Saves a new block, sets its id from the new row and hands back the
        same object (mutated in place, not a copy)."""
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO blocked_ips (source_ip, blocked_at, expires_at, event_type, "
                "rule_identifier, source, created_by, reason, dry_run) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    blocked.source_ip,
                    blocked.blocked_at.isoformat(),
                    blocked.expires_at.isoformat() if blocked.expires_at else None,
                    blocked.event_type,
                    blocked.rule_identifier,
                    blocked.source,
                    blocked.created_by,
                    blocked.reason,
                    1 if blocked.dry_run else 0,
                ),
            )
            self._conn.commit()
            blocked.id = cursor.lastrowid
        return blocked

    def update_blocked_ip(self, blocked: BlockedIP) -> bool:
        """Saves changes to an existing block (expiry, source, created_by,
        reason, dry_run, event type); True if the row still exists. The
        target, rule identifier and blocked_at never change."""
        with self._lock:
            cursor = self._conn.execute(
                "UPDATE blocked_ips SET expires_at = ?, source = ?, created_by = ?, reason = ?, "
                "dry_run = ?, event_type = ? WHERE id = ?",
                (
                    blocked.expires_at.isoformat() if blocked.expires_at else None,
                    blocked.source,
                    blocked.created_by,
                    blocked.reason,
                    1 if blocked.dry_run else 0,
                    blocked.event_type,
                    blocked.id,
                ),
            )
            self._conn.commit()
        return cursor.rowcount > 0

    def get_blocked_ip(self, blocked_id: int) -> Optional[BlockedIP]:
        """The active block with this id, or None."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT {_BLOCKED_IP_COLUMNS} FROM blocked_ips WHERE id = ?", (blocked_id,)
            ).fetchone()
        return _row_to_blocked_ip(row) if row else None

    def count_active_manual_blocks(self) -> int:
        """How many active blocks were added by hand."""
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS c FROM blocked_ips WHERE source = 'manual'"
            ).fetchone()
        return int(row["c"])

    def get_blocked_ips(self) -> List[BlockedIP]:
        """Every currently-tracked block, newest first -- for the dashboard."""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {_BLOCKED_IP_COLUMNS} FROM blocked_ips ORDER BY id DESC"
            ).fetchall()
        return [_row_to_blocked_ip(row) for row in rows]

    def get_active_block(self, source_ip: str) -> Optional[BlockedIP]:
        """The current block for source_ip, if any -- lets AutoBlocker skip
        re-blocking an IP that's already blocked."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT {_BLOCKED_IP_COLUMNS} FROM blocked_ips WHERE source_ip = ?",
                (canonical_or_raw(source_ip),),
            ).fetchone()
        return _row_to_blocked_ip(row) if row else None

    def get_expired_blocks(self, now: Optional[datetime] = None) -> List[BlockedIP]:
        """Blocks whose expires_at has passed (permanent blocks, expires_at
        IS NULL, never show up here)."""
        now = now or datetime.now(timezone.utc)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {_BLOCKED_IP_COLUMNS} FROM blocked_ips "
                "WHERE expires_at IS NOT NULL AND expires_at <= ?",
                (now.isoformat(),),
            ).fetchall()
        return [_row_to_blocked_ip(row) for row in rows]

    def remove_blocked_ip(self, blocked_id: int) -> None:
        """Drops the tracking row once a block's been lifted at the firewall."""
        with self._lock:
            self._conn.execute("DELETE FROM blocked_ips WHERE id = ?", (blocked_id,))
            self._conn.commit()

    def get_threat_intel(self, source_ip: str) -> Optional[ThreatIntelResult]:
        """The cached threat intel lookup for source_ip, if any (stale or
        not -- ThreatIntelLookup decides whether it's still fresh)."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT {_THREAT_INTEL_COLUMNS} FROM threat_intel_cache WHERE source_ip = ?",
                (source_ip,),
            ).fetchone()
        return _row_to_threat_intel(row) if row else None

    def get_threat_intel_for_ips(self, source_ips: List[str]) -> Dict[str, ThreatIntelResult]:
        """Cached lookups for several IPs at once, keyed by IP -- IPs with
        no cached lookup are just left out. For the dashboard."""
        unique_ips = list(set(source_ips))
        if not unique_ips:
            return {}
        placeholders = ", ".join("?" for _ in unique_ips)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {_THREAT_INTEL_COLUMNS} FROM threat_intel_cache "
                f"WHERE source_ip IN ({placeholders})",
                unique_ips,
            ).fetchall()
        return {row["source_ip"]: _row_to_threat_intel(row) for row in rows}

    def get_flagged_threat_intel(
        self,
        since: datetime,
        until: datetime,
        min_abuseipdb_score: int,
        min_virustotal_malicious: int,
        limit: int,
    ) -> List[Tuple[ThreatIntelResult, int]]:
        """Cached lookups at or above either threshold for IPs that were
        active in [since, until) -- raised an event then, or were looked up
        then (destination IPs never appear as an event's source) -- with
        each IP's event count in the window, worst first. For reports."""
        columns = ", ".join(f"t.{column.strip()}" for column in _THREAT_INTEL_COLUMNS.split(","))
        window = (since.isoformat(), until.isoformat())
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {columns}, COALESCE(e.c, 0) AS events FROM threat_intel_cache t "
                "LEFT JOIN (SELECT source_ip, COUNT(*) AS c FROM events "
                "WHERE timestamp >= ? AND timestamp < ? GROUP BY source_ip) e "
                "ON e.source_ip = t.source_ip "
                "WHERE (t.abuseipdb_score >= ? OR t.virustotal_malicious_count >= ?) "
                "AND (e.c IS NOT NULL OR (t.checked_at >= ? AND t.checked_at < ?)) "
                "ORDER BY COALESCE(t.abuseipdb_score, 0) DESC, "
                "COALESCE(t.virustotal_malicious_count, 0) DESC, t.source_ip LIMIT ?",
                (*window, min_abuseipdb_score, min_virustotal_malicious, *window, limit),
            ).fetchall()
        return [(_row_to_threat_intel(row), row["events"]) for row in rows]

    def save_threat_intel(self, result: ThreatIntelResult) -> None:
        """Inserts or replaces the cached lookup for result.source_ip --
        only the latest lookup per IP is kept."""
        with self._lock:
            self._conn.execute(
                f"INSERT OR REPLACE INTO threat_intel_cache ({_THREAT_INTEL_COLUMNS}) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    result.source_ip,
                    result.checked_at.isoformat(),
                    result.abuseipdb_score,
                    result.abuseipdb_reports,
                    result.virustotal_malicious_count,
                    result.virustotal_total_engines,
                    result.raw_response_summary,
                ),
            )
            self._conn.commit()

    def create_user(self, username: str, password_hash: str, role: str) -> User:
        """Adds a dashboard account and returns it. Takes an already-hashed
        password (see src/auth.py) -- nothing here ever sees a plaintext one.
        Raises ValueError if the username is taken (case-insensitively).
        Validation of the username, password and role is src/auth.py's job."""
        user = User(username=username, password_hash=password_hash, role=role)
        with self._lock:
            try:
                cursor = self._conn.execute(
                    "INSERT INTO users (username, password_hash, role, created_at, disabled) "
                    "VALUES (?, ?, ?, ?, 0)",
                    (user.username, user.password_hash, user.role, user.created_at.isoformat()),
                )
            except sqlite3.IntegrityError as exc:
                self._conn.rollback()
                if "UNIQUE" in str(exc):
                    raise ValueError(f"user {username!r} already exists") from exc
                raise ValueError(f"invalid user: {exc}") from exc
            self._conn.commit()
            user.id = cursor.lastrowid
        return user

    def get_user(self, user_id: int) -> Optional[User]:
        """The account with this id, or None."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT {_USER_COLUMNS} FROM users WHERE id = ?", (user_id,)
            ).fetchone()
        return _row_to_user(row) if row else None

    def get_user_by_username(self, username: str) -> Optional[User]:
        """The account with this username (case-insensitive), or None."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT {_USER_COLUMNS} FROM users WHERE username = ?", (username,)
            ).fetchone()
        return _row_to_user(row) if row else None

    def list_users(self) -> List[User]:
        """Every account, sorted by username (case-insensitive)."""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {_USER_COLUMNS} FROM users ORDER BY username"
            ).fetchall()
        return [_row_to_user(row) for row in rows]

    def count_users(self) -> int:
        """How many accounts exist, enabled or not."""
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()
        return int(row["c"])

    def count_enabled_admins(self) -> int:
        """How many enabled accounts have the admin role."""
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS c FROM users WHERE role = 'admin' AND disabled = 0"
            ).fetchone()
        return int(row["c"])

    def _update_user(self, user_id: int, column: str, value: Any) -> bool:
        """Sets one column on one account; True if the account exists."""
        with self._lock:
            try:
                cursor = self._conn.execute(
                    f"UPDATE users SET {column} = ? WHERE id = ?", (value, user_id)
                )
            except sqlite3.IntegrityError as exc:
                self._conn.rollback()
                raise ValueError(f"invalid {column}: {exc}") from exc
            self._conn.commit()
        return cursor.rowcount > 0

    def update_user_password(self, user_id: int, password_hash: str) -> bool:
        """Replaces an account's password hash; True if the account exists."""
        return self._update_user(user_id, "password_hash", password_hash)

    def set_user_role(self, user_id: int, role: str) -> bool:
        """Changes an account's role; True if the account exists. Raises
        ValueError for anything but "admin"/"viewer"."""
        return self._update_user(user_id, "role", role)

    def set_user_disabled(self, user_id: int, disabled: bool) -> bool:
        """Disables or re-enables an account; True if the account exists."""
        return self._update_user(user_id, "disabled", 1 if disabled else 0)

    def update_last_login(self, user_id: int, when: Optional[datetime] = None) -> bool:
        """Records a successful login (now, unless `when` is given)."""
        when = when or datetime.now(timezone.utc)
        return self._update_user(user_id, "last_login_at", when.isoformat())

    def delete_user(self, user_id: int) -> bool:
        """Removes an account; True if it existed."""
        with self._lock:
            cursor = self._conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            self._conn.commit()
        return cursor.rowcount > 0

    def add_block_history(
        self,
        blocked: BlockedIP,
        outcome: str,
        removed_by: str,
        removed_at: Optional[datetime] = None,
    ) -> BlockHistoryEntry:
        """Records that `blocked` was lifted (call it when the blocked_ips row
        is removed) and returns the history entry."""
        entry = self._history_entry(blocked, outcome, removed_by, removed_at)
        with self._lock:
            self._insert_history(entry)
            self._conn.commit()
        return entry

    def move_block_to_history(
        self,
        blocked: BlockedIP,
        outcome: str,
        removed_by: str,
        removed_at: Optional[datetime] = None,
    ) -> BlockHistoryEntry:
        """Lifts a block in the database: deletes its blocked_ips row and
        records it in block_history, in one transaction -- a crash in
        between can't lose the record or leave it in both tables."""
        entry = self._history_entry(blocked, outcome, removed_by, removed_at)
        with self._lock:
            self._conn.execute("DELETE FROM blocked_ips WHERE id = ?", (blocked.id,))
            self._insert_history(entry)
            self._conn.commit()
        return entry

    @staticmethod
    def _history_entry(
        blocked: BlockedIP, outcome: str, removed_by: str, removed_at: Optional[datetime]
    ) -> BlockHistoryEntry:
        return BlockHistoryEntry(
            source_ip=blocked.source_ip,
            source=blocked.source,
            event_type=blocked.event_type,
            reason=blocked.reason,
            created_by=blocked.created_by,
            blocked_at=blocked.blocked_at,
            expires_at=blocked.expires_at,
            removed_at=removed_at or datetime.now(timezone.utc),
            outcome=outcome,
            removed_by=removed_by,
            dry_run=blocked.dry_run,
        )

    def _insert_history(self, entry: BlockHistoryEntry) -> None:
        """Writes entry to block_history and sets its id. Called with the
        lock held; the caller commits."""
        cursor = self._conn.execute(
            "INSERT INTO block_history (source_ip, source, event_type, reason, created_by, "
            "blocked_at, expires_at, removed_at, outcome, removed_by, dry_run) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                entry.source_ip,
                entry.source,
                entry.event_type,
                entry.reason,
                entry.created_by,
                entry.blocked_at.isoformat(),
                entry.expires_at.isoformat() if entry.expires_at else None,
                entry.removed_at.isoformat(),
                entry.outcome,
                entry.removed_by,
                1 if entry.dry_run else 0,
            ),
        )
        entry.id = cursor.lastrowid

    def get_block_history(self, limit: int = 50, offset: int = 0) -> List[BlockHistoryEntry]:
        """Lifted blocks, most recently lifted first; limit/offset page."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM block_history ORDER BY removed_at DESC, id DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [_row_to_history(row) for row in rows]

    def count_block_history(self) -> int:
        """How many lifted blocks are on record."""
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS c FROM block_history").fetchone()
        return int(row["c"])

    def prune_block_history(self, before: datetime) -> int:
        """Deletes history entries lifted before `before`; returns how many."""
        with self._lock:
            cursor = self._conn.execute(
                "DELETE FROM block_history WHERE removed_at < ?", (before.isoformat(),)
            )
            self._conn.commit()
        return cursor.rowcount

    def add_audit_entry(self, entry: AuditEntry) -> AuditEntry:
        """Appends an audit log entry, sets its id and hands it back."""
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO block_audit (timestamp, actor, action, target, details, result) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    entry.timestamp.isoformat(),
                    entry.actor,
                    entry.action,
                    entry.target,
                    entry.details,
                    entry.result,
                ),
            )
            self._conn.commit()
            entry.id = cursor.lastrowid
        return entry

    def get_audit_entries(
        self,
        limit: int = 50,
        offset: int = 0,
        action: Optional[str] = None,
        actor: Optional[str] = None,
    ) -> List[AuditEntry]:
        """Audit log entries newest first, optionally only one action and/or
        one actor; limit/offset page through them."""
        where, params = _audit_filter(action, actor)
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, timestamp, actor, action, target, details, result FROM block_audit"
                f"{where} ORDER BY id DESC LIMIT ? OFFSET ?",
                (*params, limit, offset),
            ).fetchall()
        return [_row_to_audit_entry(row) for row in rows]

    def count_audit_entries(self, action: Optional[str] = None, actor: Optional[str] = None) -> int:
        """How many audit log entries match the same filters."""
        where, params = _audit_filter(action, actor)
        with self._lock:
            row = self._conn.execute(f"SELECT COUNT(*) AS c FROM block_audit{where}", params).fetchone()
        return int(row["c"])

    def list_audit_actors(self) -> List[str]:
        """Every actor that appears in the audit log, for the filter list."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT actor FROM block_audit ORDER BY actor COLLATE NOCASE"
            ).fetchall()
        return [row["actor"] for row in rows]

    def prune_audit_entries(self, before: datetime) -> int:
        """Deletes audit log entries older than `before`; returns how many.
        The only way an entry is ever removed."""
        with self._lock:
            cursor = self._conn.execute(
                "DELETE FROM block_audit WHERE timestamp < ?", (before.isoformat(),)
            )
            self._conn.commit()
        return cursor.rowcount

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """The connection, with the lock held, as one transaction: committed
        when the block ends, rolled back if it raises. For code that
        keeps its own tables in this database (src/incidents/store.py)."""
        with self._lock:
            try:
                yield self._conn
            except BaseException:
                self._conn.rollback()
                raise
            self._conn.commit()

    def close(self) -> None:
        """closes the connection, call this when you're done with it"""
        with self._lock:
            self._conn.close()

    def __enter__(self) -> Database:
        return self

    def __exit__(self, *_exc_info: object) -> None:
        self.close()
