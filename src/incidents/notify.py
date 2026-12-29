"""Which incident changes are announced on the notification channels
(incidents.notifications in config.yaml)."""

from __future__ import annotations

from collections import OrderedDict
from datetime import datetime
from typing import Callable, Tuple

from src.config import IncidentNotificationsConfig
from src.incidents.correlator import CLOSED, IncidentChange
from src.incidents.models import Incident
from src.incidents.scoring import severity_rank

# incidents whose last announcement is remembered; the oldest go first
MAX_REMEMBERED = 10_000


class IncidentNotifier:
    """An IncidentService listener: announces an incident when it reaches
    min_severity and, with notify_on_escalation, again each time its
    severity goes up -- at most once per cooldown_seconds and incident. An
    escalation during the cooldown is announced with the incident's next
    event after it."""

    def __init__(
        self,
        settings: IncidentNotificationsConfig,
        send: Callable[[Incident], None],
        clock: Callable[[], datetime],
    ) -> None:
        self.settings = settings
        self.send = send
        self.clock = clock
        # incident id -> (severity rank announced, when)
        self._announced: OrderedDict[int, Tuple[int, datetime]] = OrderedDict()

    def __call__(self, change: IncidentChange) -> None:
        incident = change.incident
        if change.kind == CLOSED or incident.id is None:
            return
        rank = severity_rank(incident.severity)
        if rank < severity_rank(self.settings.min_severity):
            return
        now = self.clock()
        previous = self._announced.get(incident.id)
        if previous is not None:
            if not self.settings.notify_on_escalation or rank <= previous[0]:
                return
            if (now - previous[1]).total_seconds() < self.settings.cooldown_seconds:
                return
        self._announced[incident.id] = (rank, now)
        self._announced.move_to_end(incident.id)
        if len(self._announced) > MAX_REMEMBERED:
            self._announced.popitem(last=False)
        self.send(incident)
