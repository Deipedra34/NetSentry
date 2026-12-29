"""Grouping events into incidents (src/incidents/correlator.py)."""

from __future__ import annotations

import pytest

from src.database import Database, Event, ThreatIntelResult
from src.incidents import correlator as correlator_module
from src.incidents.store import IncidentStore
from tests.incident_helpers import at, correlator, feed

ATTACKER = "203.0.113.5"


def test_one_attacker_is_one_incident() -> None:
    target = correlator(Database(":memory:"))
    assert [c.kind for c in feed(target, "PORT_SCAN", ATTACKER, 0)] == ["opened"]
    changes = feed(target, "BRUTE_FORCE", ATTACKER, 300)
    assert [c.kind for c in changes] == ["updated"]
    feed(target, "BEACONING", ATTACKER, 900)
    items, total = IncidentStore(target.database).list()
    assert total == 1
    assert items[0].stages == ["reconnaissance", "credential_access", "command_and_control"]
    assert items[0].event_count == 3
    assert (items[0].first_seen, items[0].last_seen) == (at(0), at(900))
    assert items[0].score.to_dict() == {
        "base": 55, "stages": 16, "volume": 2, "intel": 0, "progression": 0, "total": 73,
    }
    assert IncidentStore(target.database).events(items[0].id)[1] == 3


def test_other_actors_have_their_own_incidents() -> None:
    target = correlator(Database(":memory:"))
    feed(target, "PORT_SCAN", ATTACKER)
    feed(target, "PORT_SCAN", "203.0.113.6")
    assert target.open_count == 2


@pytest.mark.parametrize("gap, incidents", [(900, 1), (901, 2)])
def test_the_merge_window(gap: int, incidents: int) -> None:
    target = correlator(Database(":memory:"), window_seconds=900)
    feed(target, "PORT_SCAN", ATTACKER, 0)
    changes = feed(target, "PORT_SCAN", ATTACKER, gap)
    items, total = IncidentStore(target.database).list()
    assert total == incidents
    if incidents == 2:
        # the actor's older incident is closed when the new one opens
        assert [c.kind for c in changes] == ["closed", "opened"]
        assert [i.status for i in items] == ["open", "closed"]
        assert items[1].closed_at == at(901)


def test_out_of_order_events_never_move_last_seen_back() -> None:
    target = correlator(Database(":memory:"))
    feed(target, "PORT_SCAN", ATTACKER, 100)
    feed(target, "PORT_SCAN", ATTACKER, 40)
    item = IncidentStore(target.database).list()[0][0]
    assert (item.first_seen, item.last_seen, item.event_count) == (at(40), at(100), 2)


def test_a_very_late_event_gets_a_closed_incident_of_its_own() -> None:
    target = correlator(Database(":memory:"))
    feed(target, "PORT_SCAN", ATTACKER, 10_000)
    assert [c.kind for c in feed(target, "PORT_SCAN", ATTACKER, 0)] == ["closed"]
    items, _ = IncidentStore(target.database).list()
    assert [(i.status, i.last_seen) for i in items] == [("open", at(10_000)), ("closed", at(0))]
    # the current incident is still the one that grows
    feed(target, "PORT_SCAN", ATTACKER, 10_010)
    assert IncidentStore(target.database).list()[0][0].event_count == 2


def test_severity_escalation_is_reported_once() -> None:
    target = correlator(Database(":memory:"))
    assert feed(target, "PORT_SCAN", ATTACKER, 0)[0].escalated is False
    assert feed(target, "PORT_SCAN", ATTACKER, 1)[0].escalated is False
    assert feed(target, "BEACONING", ATTACKER, 2)[0].escalated is True
    assert feed(target, "BEACONING", ATTACKER, 3)[0].escalated is False


def test_links_are_capped_but_counting_goes_on() -> None:
    target = correlator(Database(":memory:"), max_events_per_incident=10)
    for i in range(25):
        feed(target, "PORT_SCAN", ATTACKER, i)
    item = IncidentStore(target.database).list()[0][0]
    assert item.event_count == 25
    assert IncidentStore(target.database).events(item.id)[1] == 10


def test_the_threat_intel_cache_raises_the_score() -> None:
    database = Database(":memory:")
    database.save_threat_intel(ThreatIntelResult(source_ip=ATTACKER, checked_at=at(0), abuseipdb_score=90))
    target = correlator(database)
    feed(target, "PORT_SCAN", ATTACKER)
    feed(target, "PORT_SCAN", "203.0.113.6")
    scores = {i.actor_key: i.score.intel for i in IncidentStore(database).list()[0]}
    assert scores == {f"ip:{ATTACKER}": 10, "ip:203.0.113.6": 0}


def test_state_survives_a_restart() -> None:
    database = Database(":memory:")
    feed(correlator(database), "PORT_SCAN", ATTACKER, 0)
    restarted = correlator(database)
    assert restarted.open_count == 1
    assert feed(restarted, "BRUTE_FORCE", ATTACKER, 60)[0].kind == "updated"


def test_a_failed_event_leaves_no_trace(monkeypatch: pytest.MonkeyPatch) -> None:
    target = correlator(Database(":memory:"))
    feed(target, "PORT_SCAN", ATTACKER, 0)

    def broken(*_args: object) -> bool:
        raise RuntimeError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(correlator_module.store, "attach_event", broken)
        with pytest.raises(RuntimeError):
            feed(target, "PORT_SCAN", ATTACKER, 1)
    assert IncidentStore(target.database).list()[0][0].event_count == 1
    feed(target, "PORT_SCAN", ATTACKER, 2)
    assert IncidentStore(target.database).list()[0][0].event_count == 2


def test_only_stored_events_are_accepted() -> None:
    target = correlator(Database(":memory:"))
    with pytest.raises(ValueError):
        target.process(Event(event_type="PORT_SCAN", source_ip=ATTACKER, details="x"))


def test_hostile_details_never_reach_an_incident() -> None:
    target = correlator(Database(":memory:"))
    feed(target, "plugin_x_hit", "<img src=x>", 0, "<script>alert(1)</script>")
    item = IncidentStore(target.database).list()[0][0]
    assert item.actor_key == "unknown"
    assert item.title == "Other by unknown actor"
    assert "<" not in str(item.to_dict())
