"""Pivots: a victim that later acts as an attacker."""

from __future__ import annotations

from typing import Any

import pytest

from src.config import IncidentsConfig
from src.database import Database
from src.incidents.correlator import Correlator
from src.incidents.store import IncidentStore
from tests.incident_helpers import correlator, feed

ATTACKER, VICTIM = "203.0.113.5", "10.0.0.5"
ATTACK = f"SSH brute force: 30 attempts to {VICTIM}:22 in 60s (threshold: 10); pattern: single-target"


def _by_actor(target: Correlator) -> dict:
    return {i.actor_key: i for i in IncidentStore(target.database).list()[0]}


def _attack_then(target: Correlator, event_type: str, seconds: float, details: str = ATTACK) -> Any:
    feed(target, "BRUTE_FORCE", ATTACKER, 0, details)
    feed(target, event_type, VICTIM, seconds)
    items = _by_actor(target)
    return items[f"ip:{ATTACKER}"], items[f"ip:{VICTIM}"]


def test_a_victim_acting_at_a_later_stage_is_a_pivot() -> None:
    target = correlator(Database(":memory:"))
    first, second = _attack_then(target, "BEACONING", 600)
    assert second.pivot_from == first.id
    assert first.progressed is True
    assert first.score.progression == 10
    assert second.progressed is False
    # linked, not merged
    assert (first.event_count, second.event_count) == (1, 1)
    # the progression points stay when the incident grows
    feed(target, "BRUTE_FORCE", ATTACKER, 700, ATTACK)
    assert _by_actor(target)[f"ip:{ATTACKER}"].score.progression == 10


def test_the_change_list_names_both_incidents() -> None:
    target = correlator(Database(":memory:"))
    feed(target, "BRUTE_FORCE", ATTACKER, 0, ATTACK)
    changes = feed(target, "BEACONING", VICTIM, 60)
    assert [(c.kind, c.incident.actor_key) for c in changes] == [
        ("opened", f"ip:{VICTIM}"), ("updated", f"ip:{ATTACKER}"),
    ]


@pytest.mark.parametrize(
    "event_type, seconds",
    [
        ("PORT_SCAN", 60),  # an earlier stage
        ("BRUTE_FORCE", 60),  # the same stage
        ("ML_ANOMALY", 60),  # not a progression stage
        ("BEACONING", 3601),  # after pivot_window_seconds
        ("BEACONING", -60),  # before the attack
    ],
)
def test_no_pivot(event_type: str, seconds: float) -> None:
    first, second = _attack_then(correlator(Database(":memory:")), event_type, seconds)
    assert second.pivot_from is None
    assert first.progressed is False


def test_no_pivot_when_disabled() -> None:
    first, second = _attack_then(correlator(Database(":memory:"), link_by_host=False), "BEACONING", 60)
    assert second.pivot_from is None and first.progressed is False


def test_no_pivot_through_whitelisted_infrastructure() -> None:
    target = Correlator(Database(":memory:"), IncidentsConfig(), whitelist=["10.0.0.0/24"])
    first, second = _attack_then(target, "BEACONING", 60)
    assert second.pivot_from is None and first.progressed is False


def test_no_pivot_through_an_unknown_destination() -> None:
    first, second = _attack_then(correlator(Database(":memory:")), "BEACONING", 60,
                                 "SSH brute force: 30 attempts across 5 targets")
    assert second.pivot_from is None and first.progressed is False


def test_two_hosts_never_pivot_into_each_other() -> None:
    target = correlator(Database(":memory:"))
    feed(target, "BRUTE_FORCE", ATTACKER, 0, ATTACK)
    feed(target, "SYN_FLOOD", VICTIM, 60, "x")
    feed(target, "BRUTE_FORCE", VICTIM, 61, f"SSH brute force: 30 attempts to {ATTACKER}:22 in 60s")
    items = _by_actor(target)
    assert items[f"ip:{VICTIM}"].pivot_from == items[f"ip:{ATTACKER}"].id
    feed(target, "SYN_FLOOD", ATTACKER, 62, "x")
    assert _by_actor(target)[f"ip:{ATTACKER}"].pivot_from is None


def test_pivots_are_found_after_a_restart() -> None:
    database = Database(":memory:")
    feed(correlator(database), "BRUTE_FORCE", ATTACKER, 0, ATTACK)
    feed(correlator(database), "BEACONING", VICTIM, 60)
    assert _by_actor(correlator(database))[f"ip:{VICTIM}"].pivot_from is not None


def test_remembered_victims_are_bounded() -> None:
    target = correlator(Database(":memory:"), max_open_incidents=10)
    for i in range(100):
        feed(target, "BRUTE_FORCE", ATTACKER, i, f"SSH brute force: 30 attempts to 10.0.1.{i}:22 in 60s")
    assert len(target._victims) == 10
