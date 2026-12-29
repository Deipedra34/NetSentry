"""The correlator: turns committed events into incidents
(docs/incidents-design.md "Correlation").

It reads only what the events table stores and only event timestamps, so
replaying the table (--rebuild-incidents) takes the same decisions as the
live path. One event is one transaction; the copy of the open incidents
kept in memory is reloaded from the database if one ever fails.
"""

from __future__ import annotations

import heapq
import logging
import sqlite3
import threading
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, Optional, Set, Tuple

from src.addresses import DEFAULT_AGGREGATE_PREFIX_LENGTH, canonical, canonical_or_raw, in_networks, parse_networks
from src.config import IncidentsConfig
from src.database import Database, Event
from src.incidents import store
from src.incidents.actors import OVERFLOW_PREFIX, VICTIM_TYPES, actor_key, destination
from src.incidents.models import Incident
from src.incidents.scoring import intel_flagged, never_lower, score, severity_rank
from src.incidents.stages import StageTable, stage_rank
from src.notifications import event_level

logger = logging.getLogger("netsentry.incidents")

OPENED = "opened"
UPDATED = "updated"
CLOSED = "closed"
# the overflow warning is logged at most this often (event time)
OVERFLOW_WARNING_SECONDS = 60


@dataclass(frozen=True)
class IncidentChange:
    """What one event (or an idle check) did to an incident. escalated is
    true when an existing incident's severity went up."""

    kind: str
    incident: Incident
    escalated: bool = False


def _utc(when: datetime) -> datetime:
    """Event times compare and sort as UTC; a naive one is taken as UTC."""
    return when.replace(tzinfo=timezone.utc) if when.tzinfo is None else when.astimezone(timezone.utc)


class Correlator:
    """Correlates events into one database. Only one may run per database
    at a time (src/incidents/lease.py)."""

    def __init__(
        self,
        database: Database,
        settings: IncidentsConfig,
        prefix_length: int = DEFAULT_AGGREGATE_PREFIX_LENGTH,
        whitelist: Optional[List[str]] = None,
    ) -> None:
        self.database = database
        self.settings = settings
        self.prefix_length = prefix_length
        self.stages = StageTable(settings.stage_overrides)
        self._window = timedelta(seconds=settings.window_seconds)
        self._idle = timedelta(seconds=settings.idle_close_seconds)
        self._lock = threading.Lock()
        # the open incidents by actor key; at most one per actor
        self._open: Dict[str, Incident] = {}
        # (a last_seen it once had, actor key) per open incident, earliest
        # first, so an idle check looks only at the ones that may be due;
        # an actor is in it once, however many incidents it has had
        self._idle_queue: List[Tuple[datetime, str]] = []
        self._queued: Set[str] = set()
        self._pivot_window = timedelta(seconds=settings.pivot_window_seconds)
        # shared infrastructure (a DNS server, the gateway): everyone talks
        # to it, so it never links two incidents
        self._whitelist = parse_networks(whitelist or [])
        # a victim's address -> (the incident it was a victim in, when);
        # least recently attacked first, at most max_open_incidents
        self._victims: Dict[str, Tuple[int, datetime]] = {}
        self._overflow_warned: Optional[datetime] = None
        with self.database.transaction() as conn:
            self.load_in(conn)

    @property
    def open_count(self) -> int:
        """How many open incidents are held in memory."""
        return len(self._open)

    def load_in(self, conn: sqlite3.Connection) -> None:
        """Replaces what is held in memory with the database's state."""
        self._open = {incident.actor_key: incident for incident in store.open_incidents(conn)}
        self._idle_queue = [(incident.last_seen, key) for key, incident in self._open.items()]
        heapq.heapify(self._idle_queue)
        self._queued = set(self._open)
        self._victims = {}
        if self.settings.link_by_host:
            recent = store.recent_victims(conn, sorted(VICTIM_TYPES), self.settings.max_open_incidents)
            for incident_id, event_type, details, when in reversed(recent):
                self._remember_victim(incident_id, event_type, details, _utc(when))

    def process(self, event: Event) -> List[IncidentChange]:
        """Adds one committed event (it must have its id) to the incident it
        belongs to, and returns what changed."""
        return self._run(lambda conn: self.process_in(conn, event))

    def close_idle(self, now: datetime) -> List[IncidentChange]:
        """Closes every incident idle for idle_close_seconds at now, which
        the caller's clock provides."""
        return self._run(lambda conn: self.close_idle_in(conn, _utc(now)))

    def prune(self, now: datetime) -> int:
        """Deletes incidents closed more than keep_days before now; returns
        how many. With keep_days 0 everything is kept."""
        if self.settings.keep_days <= 0:
            return 0
        with self._lock, self.database.transaction() as conn:
            return store.prune_closed(conn, _utc(now) - timedelta(days=self.settings.keep_days))

    def _run(self, action: Callable[[sqlite3.Connection], List[IncidentChange]]) -> List[IncidentChange]:
        """action in one transaction; if it fails nothing of it is kept, in
        the database or in memory."""
        with self._lock:
            try:
                with self.database.transaction() as conn:
                    return action(conn)
            except BaseException:
                with self.database.transaction() as conn:
                    self.load_in(conn)
                raise

    def close_idle_in(self, conn: sqlite3.Connection, now: datetime) -> List[IncidentChange]:
        """close_idle() inside the caller's transaction."""
        changes: List[IncidentChange] = []
        while self._idle_queue and self._idle_queue[0][0] + self._idle <= now:
            _, key = heapq.heappop(self._idle_queue)
            self._queued.discard(key)
            incident = self._open.get(key)
            if incident is None:
                continue
            if incident.last_seen + self._idle <= now:
                changes.append(self._close(conn, incident, now))
            else:  # it had events since it was queued
                self._queue_idle_check(incident)
        return changes

    def _queue_idle_check(self, incident: Incident) -> None:
        if incident.actor_key not in self._queued:
            self._queued.add(incident.actor_key)
            heapq.heappush(self._idle_queue, (incident.last_seen, incident.actor_key))

    def process_in(self, conn: sqlite3.Connection, event: Event) -> List[IncidentChange]:
        """process() inside the caller's transaction (used by a rebuild)."""
        if event.id is None:
            raise ValueError("only a stored event can be correlated")
        when = _utc(event.timestamp)
        stage = self.stages.stage(event.event_type)
        key = actor_key(event.event_type, event.source_ip, event.details, self.prefix_length)
        changes = self.close_idle_in(conn, when)
        incident = self._joinable(conn, key, when)
        if self._full(key):
            # no room for one more open incident: this actor's events go to
            # the stage's shared overflow incident
            key = f"{OVERFLOW_PREFIX}{stage}"
            self._warn_overflow(when)
            incident = self._joinable(conn, key, when)
        if incident is None:
            incident = self._new(conn, key, event.id, when, changes)
        source = self._pivot_source(conn, incident, event, stage, when)
        if source is not None:
            incident.pivot_from = source.id
        change = self._add(conn, incident, event, stage, when)
        changes.append(change)
        if source is not None:
            changes.append(self._mark_progressed(conn, source))
        if self.settings.link_by_host and not incident.overflow and change.incident.id is not None:
            self._remember_victim(change.incident.id, event.event_type, event.details, when)
        return changes

    def _remember_victim(self, incident_id: int, event_type: str, details: str, when: datetime) -> None:
        victim = destination(event_type, details) if event_type in VICTIM_TYPES else None
        if victim is None or in_networks(victim, self._whitelist):
            return
        self._victims.pop(victim, None)
        self._victims[victim] = (incident_id, when)
        if len(self._victims) > self.settings.max_open_incidents:
            del self._victims[next(iter(self._victims))]

    def _pivot_source(
        self, conn: sqlite3.Connection, incident: Incident, event: Event, stage: str, when: datetime
    ) -> Optional[Incident]:
        """The incident this event's source was a victim of, if the event
        is the source acting at a later stage than that incident reached:
        the attacker seems to have moved on to the victim."""
        rank = stage_rank(stage)
        if rank is None or incident.pivot_from is not None or not incident.actor_key.startswith(("ip:", "net:")):
            return None
        host = canonical(event.source_ip)
        victim = self._victims.get(host) if host is not None else None
        if victim is None or not timedelta(0) <= when - victim[1] <= self._pivot_window:
            return None
        source = store.get_incident(conn, victim[0])
        if source is None or source.id == incident.id or (incident.id is not None and source.pivot_from == incident.id):
            return None
        reached = [stage_rank(name) for name in source.stages]
        return source if all(other is None or rank > other for other in reached) else None

    def _mark_progressed(self, conn: sqlite3.Connection, source: Incident) -> IncidentChange:
        """Raises the score of an incident that led to another one."""
        before = severity_rank(source.severity)
        source.progressed = True
        source.score = never_lower(source.score, score(
            source.max_event_severity, len(source.stages), source.event_count, source.score.intel > 0, True
        ))
        store.update_incident(conn, source)
        if source.actor_key in self._open and self._open[source.actor_key].id == source.id:
            self._open[source.actor_key] = source
        return IncidentChange(UPDATED, source, severity_rank(source.severity) > before)

    def _fits(self, incident: Incident, when: datetime) -> bool:
        """Within window_seconds of the incident on either side: events can
        arrive a little out of order. An overflow incident covers one
        window from its start and no more."""
        if incident.overflow:
            return incident.first_seen <= when <= incident.first_seen + self._window
        return incident.first_seen - self._window <= when <= incident.last_seen + self._window

    def _joinable(self, conn: sqlite3.Connection, key: str, when: datetime) -> Optional[Incident]:
        """The actor's incident this event belongs to: the open one, or the
        latest closed one, which is then reopened."""
        current = self._open.get(key)
        if current is not None:
            return replace(current, stages=list(current.stages)) if self._fits(current, when) else None
        latest = store.latest_for_actor(conn, key)
        return latest if latest is not None and self._fits(latest, when) else None

    def _new(
        self, conn: sqlite3.Connection, key: str, event_id: int, when: datetime, changes: List[IncidentChange]
    ) -> Incident:
        """A new incident for key. An actor has one open incident: an older
        one still open is closed first."""
        previous = self._open.get(key)
        if previous is not None and previous.last_seen < when:
            changes.append(self._close(conn, previous, when))
        return Incident(actor_key=key, first_event_id=event_id, first_seen=when, last_seen=when,
                        overflow=key.startswith(OVERFLOW_PREFIX))

    def _full(self, key: str) -> bool:
        """No open incident for key and no room for another."""
        return key not in self._open and len(self._open) >= self.settings.max_open_incidents

    def _warn_overflow(self, when: datetime) -> None:
        last = self._overflow_warned
        if last is None or abs(when - last) >= timedelta(seconds=OVERFLOW_WARNING_SECONDS):
            self._overflow_warned = when
            logger.warning(
                "%d incidents are open (incidents.max_open_incidents); events of new actors go to shared "
                "overflow incidents until some close", len(self._open),
            )

    def _close(self, conn: sqlite3.Connection, incident: Incident, now: datetime) -> IncidentChange:
        """Closes an open incident. closed_at is when it had been idle long
        enough, however late that is noticed, and never after now."""
        closed = replace(incident, status="closed", closed_at=min(now, incident.last_seen + self._idle))
        store.update_incident(conn, closed)
        held = self._open.get(incident.actor_key)
        if held is not None and held.id == incident.id:
            del self._open[incident.actor_key]
        return IncidentChange(CLOSED, closed)

    def _intel(self, conn: sqlite3.Connection, source_ip: str) -> bool:
        """Whether the threat intel cache flags the source. The cache table
        only: correlating never causes a lookup."""
        row = conn.execute(
            "SELECT abuseipdb_score, virustotal_malicious_count FROM threat_intel_cache WHERE source_ip = ?",
            (canonical_or_raw(source_ip),),
        ).fetchone()
        return row is not None and intel_flagged(row[0], row[1])

    def _add(
        self, conn: sqlite3.Connection, incident: Incident, event: Event, stage: str, when: datetime
    ) -> IncidentChange:
        """Counts the event into incident, rescores it and writes both."""
        assert event.id is not None  # nosec B101 - checked by process_in()
        before = severity_rank(incident.severity)
        # the type's own level: a plugin event's individual severity isn't
        # stored, so a rebuild couldn't see it
        level = event_level(event.event_type)
        if incident.event_count == 0 or severity_rank(level) > severity_rank(incident.max_event_severity):
            incident.max_event_severity = level
        if stage not in incident.stages:
            incident.stages.append(stage)
        incident.event_count += 1
        incident.first_seen = min(incident.first_seen, when)
        incident.last_seen = max(incident.last_seen, when)
        incident.status, incident.closed_at = "open", None
        intel = incident.score.intel > 0 or self._intel(conn, event.source_ip)
        incident.score = never_lower(incident.score, score(
            incident.max_event_severity, len(incident.stages), incident.event_count, intel, incident.progressed
        ))
        opened = incident.id is None
        if opened:
            store.insert_incident(conn, incident)
        else:
            store.update_incident(conn, incident)
        assert incident.id is not None  # nosec B101 - set by insert_incident()
        if incident.event_count <= self.settings.max_events_per_incident:
            store.attach_event(conn, incident.id, event.id, stage)
        current = self._open.get(incident.actor_key)
        if current is not None and current.id != incident.id:
            # a very late event, older than the actor's open incident: its
            # own incident is already over
            return self._close(conn, incident, incident.last_seen + self._idle)
        if current is None:
            self._queue_idle_check(incident)
        self._open[incident.actor_key] = incident
        escalated = not opened and severity_rank(incident.severity) > before
        return IncidentChange(OPENED if opened else UPDATED, incident, escalated)
