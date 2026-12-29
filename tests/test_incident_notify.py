"""Which incident changes are announced (src/incidents/notify.py)."""

from __future__ import annotations

from typing import Any, List

import pytest

from src.config import IncidentNotificationsConfig
from src.incidents import notify
from src.incidents.correlator import IncidentChange
from src.incidents.models import Incident
from src.incidents.notify import IncidentNotifier
from src.incidents.scoring import Score
from tests.incident_helpers import at, incident


class _Harness:
    def __init__(self, **settings: Any) -> None:
        self.sent: List[Incident] = []
        self.now = 0.0
        self.notifier = IncidentNotifier(
            IncidentNotificationsConfig(enabled=True, **settings), self.sent.append, lambda: at(self.now)
        )

    def change(self, base: int, seconds: float = 0, kind: str = "updated", number: int = 1) -> int:
        """Reports a change of incident `number`; how many were sent so far."""
        self.now = seconds
        self.notifier(IncidentChange(kind, incident(id=number, score=Score(base=base))))
        return len(self.sent)


def test_only_min_severity_and_above() -> None:
    harness = _Harness()
    assert harness.change(30, kind="opened") == 0
    assert harness.change(55) == 1


def test_each_incident_is_announced_once() -> None:
    harness = _Harness()
    assert harness.change(55, 0) == 1
    assert harness.change(55, 5000) == 1
    assert harness.change(55, 5000, number=2) == 2


def test_escalation_is_announced_after_the_cooldown() -> None:
    harness = _Harness(cooldown_seconds=600)
    assert harness.change(55, 0) == 1
    assert harness.change(75, 599) == 1
    assert harness.change(75, 600) == 2
    assert harness.change(75, 9999) == 2


def test_escalation_can_be_turned_off() -> None:
    harness = _Harness(notify_on_escalation=False, cooldown_seconds=0)
    harness.change(55, 0)
    assert harness.change(75, 9999) == 1


def test_a_close_is_not_announced() -> None:
    assert _Harness().change(75, kind="closed") == 0


def test_the_memory_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(notify, "MAX_REMEMBERED", 5)
    harness = _Harness()
    for number in range(20):
        harness.change(55, number=number)
    assert len(harness.notifier._announced) == 5
