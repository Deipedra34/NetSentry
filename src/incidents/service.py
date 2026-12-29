"""IncidentService: the correlator as the detection engine runs it.

Holds the lease, feeds events to the correlator, runs the idle check and
retention on a clock, and tells listeners what changed.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Callable, Iterable, List, Optional

from src.config import Config
from src.database import Database, Event
from src.incidents.correlator import UPDATED, Correlator, IncidentChange
from src.incidents.lease import CorrelatorLease
from src.incidents.notify import IncidentNotifier

if TYPE_CHECKING:
    from src.notifications import NotificationDispatcher
    from src.siem.dispatcher import SiemForwarder

logger = logging.getLogger("netsentry.incidents")

Listener = Callable[[IncidentChange], None]
TICK_INTERVAL = timedelta(seconds=30)
PRUNE_INTERVAL = timedelta(hours=1)


def _now() -> datetime:
    return datetime.now(timezone.utc)


class IncidentService:
    """Runs correlation for one database while it holds the lease. Without
    it (another NetSentry correlates into the same database) events are
    left alone, and the lease is tried again on every tick."""

    def __init__(
        self,
        database: Database,
        config: Config,
        clock: Callable[[], datetime] = _now,
        listeners: Iterable[Listener] = (),
    ) -> None:
        self.database = database
        self.config = config
        self.clock = clock
        self.lease = CorrelatorLease(database)
        self.listeners: List[Listener] = list(listeners)
        self._correlator: Optional[Correlator] = None
        self._waiting = False
        self._next_tick: Optional[datetime] = None
        self._next_prune: Optional[datetime] = None
        self.tick()

    @property
    def active(self) -> bool:
        """True while this process is the one correlating."""
        return self._correlator is not None

    def tick(self) -> None:
        """Renews the lease, closes idle incidents and applies retention.
        Cheap to call often: it does something every TICK_INTERVAL."""
        now = self.clock()
        if self._next_tick is not None and now < self._next_tick:
            return
        self._next_tick = now + TICK_INTERVAL
        if not self.lease.acquire(now):
            if not self._waiting:
                logger.warning("Another NetSentry correlates incidents into this database; this one won't")
            self._waiting, self._correlator = True, None
            return
        if self._correlator is None:
            self._waiting = False
            self._correlator = Correlator(
                self.database,
                self.config.incidents,
                prefix_length=self.config.ipv6.aggregate_prefix_length,
                whitelist=self.config.whitelist,
            )
        self._publish(self._correlator.close_idle(now))
        if self._next_prune is None or now >= self._next_prune:
            self._next_prune = now + PRUNE_INTERVAL
            removed = self._correlator.prune(now)
            if removed:
                logger.info("Deleted %d incidents closed over %d days ago", removed, self.config.incidents.keep_days)

    def handle(self, event: Event) -> List[IncidentChange]:
        """Correlates one committed event; returns what changed."""
        self.tick()
        if self._correlator is None:
            return []
        changes = self._correlator.process(event)
        self._publish(changes)
        return changes

    def _publish(self, changes: List[IncidentChange]) -> None:
        for change in changes:
            for listener in self.listeners:
                try:
                    listener(change)
                except Exception:  # noqa: BLE001 - one consumer's failure must not affect the others
                    logger.exception("An incident listener raised an exception")

    def close(self) -> None:
        """Stops correlating and releases the lease (shutdown)."""
        self._correlator = None
        self.lease.release()


def siem_listener(siem: SiemForwarder) -> Listener:
    """Forwards a summary when an incident opens, escalates or closes, not
    for every event that joins one: the events are forwarded themselves."""

    def forward(change: IncidentChange) -> None:
        if change.kind == UPDATED and not change.escalated:
            return
        siem.forward_incident(change.incident, "escalated" if change.kind == UPDATED else change.kind)

    return forward


def build_incident_service(
    database: Database,
    config: Config,
    notifier: Optional[NotificationDispatcher] = None,
    siem: Optional[SiemForwarder] = None,
    clock: Callable[[], datetime] = _now,
) -> Optional[IncidentService]:
    """The service with the outputs config.incidents asks for, or None
    when incidents are disabled."""
    settings = config.incidents
    if not settings.enabled:
        return None
    listeners: List[Listener] = []
    if settings.notifications.enabled and notifier is not None:
        listeners.append(IncidentNotifier(settings.notifications, notifier.notify_incident, clock))
    if settings.siem_summary and siem is not None:
        listeners.append(siem_listener(siem))
    return IncidentService(database, config, clock, listeners)
