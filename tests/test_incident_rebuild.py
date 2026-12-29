"""--rebuild-incidents and the live path give the same incidents."""

from __future__ import annotations

import random
from typing import Any, Dict, List

import pytest

from src.config import Config
from src.database import Database
from src.incidents import rebuild, store
from src.incidents.correlator import Correlator
from src.incidents.lease import CorrelatorLease
from src.incidents.rebuild import RebuildRefused, rebuild_incidents
from src.incidents.store import IncidentStore
from tests.incident_helpers import at, feed


def _snapshot(database: Database) -> List[Dict[str, Any]]:
    """Every incident without its id; pivots by the other's fingerprint."""
    with database.transaction() as conn:
        rows = conn.execute("SELECT * FROM incidents").fetchall()
        prints = {row["id"]: row["fingerprint"] for row in rows}
        links = {
            row["id"]: [tuple(link) for link in conn.execute(
                "SELECT event_id, stage FROM incident_events WHERE incident_id = ? ORDER BY event_id", (row["id"],)
            )]
            for row in rows
        }
    result = []
    for row in rows:
        data = dict(row)
        data["links"] = links[data.pop("id")]
        del data["revision"]  # counts changes, not part of an incident
        data["pivot_from"] = prints.get(data["pivot_from"])
        result.append(data)
    return sorted(result, key=lambda data: data["fingerprint"])


def _random_traffic(target: Correlator, seed: int, count: int = 400) -> None:
    """A mix of actors, stages, floods, brute force victims, quiet gaps
    and events that arrive out of order."""
    rng = random.Random(seed)
    hosts = [f"10.0.0.{n}" for n in range(1, 13)] + ["2a00:1450:4001:1::5", "2a00:1450:4001:1::6", "bad source"]
    seconds = 0.0
    for _ in range(count):
        seconds += rng.choice([1, 5, 60, 400, 3000]) * rng.random()
        when = seconds - rng.choice([0, 0, 0, 30, 2000])
        host = rng.choice(hosts)
        victim = rng.choice(hosts[:12])
        event_type, details = rng.choice([
            ("PORT_SCAN", "20 distinct ports"),
            ("BRUTE_FORCE", f"SSH brute force: 30 attempts to {victim}:22 in 60s"),
            ("SYN_FLOOD", f"500 SYN packets within 5s (target {victim})"),
            ("BEACONING", f"Beaconing: {host} -> 203.0.113.9:443 every ~60s"),
            ("DATA_EXFILTRATION", "Possible exfiltration"),
            ("ML_ANOMALY", "Anomalous traffic pattern"),
            ("NDP_SPOOF", "MAC 02:00:00:00:00:66 claimed 40 IPv6 addresses"),
        ])
        feed(target, event_type, host, when, details)


@pytest.mark.parametrize("seed", range(5))
@pytest.mark.parametrize("settings", [{}, {"max_open_incidents": 10, "idle_close_seconds": 600}])
def test_live_and_rebuilt_incidents_are_equal(seed: int, settings: Dict[str, int]) -> None:
    config = Config()
    for name, value in settings.items():
        setattr(config.incidents, name, value)
    config.incidents.keep_days = 0
    database = Database(":memory:")
    live = Correlator(database, config.incidents)
    _random_traffic(live, seed)
    now = at(10**7)
    live.close_idle(now)
    before = _snapshot(database)
    assert len(before) > 10
    assert any(row["pivot_from"] for row in before)
    result = rebuild_incidents(database, config, now)
    assert (result.events, result.incidents) == (400, len(before))
    assert _snapshot(database) == before


def test_a_database_from_before_incidents_can_be_filled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rebuild, "BATCH_SIZE", 2)
    from tests.incident_helpers import log

    database = Database(":memory:")
    for i in range(5):
        log(database, "PORT_SCAN", "203.0.113.5", i)
    result = rebuild_incidents(database, Config(), at(100))
    assert (result.events, result.incidents) == (5, 1)
    assert IncidentStore(database).list()[0][0].event_count == 5
    assert database.count_events() == 5


def test_rebuild_is_refused_while_a_correlator_runs() -> None:
    database = Database(":memory:")
    lease = CorrelatorLease(database)
    assert lease.acquire(at(0))
    with pytest.raises(RebuildRefused, match="stop it first"):
        rebuild_incidents(database, Config(), at(1))
    lease.release()
    rebuild_incidents(database, Config(), at(1))
    # and it gives its own lease back
    assert CorrelatorLease(database).acquire(at(2))


def test_a_failed_rebuild_keeps_the_old_incidents(monkeypatch: pytest.MonkeyPatch) -> None:
    database = Database(":memory:")
    config = Config()
    feed(Correlator(database, config.incidents), "PORT_SCAN", "203.0.113.5")
    before = _snapshot(database)

    def broken(*_args: object) -> None:
        raise RuntimeError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(store, "insert_incident", broken)
        with pytest.raises(RuntimeError):
            rebuild_incidents(database, config, at(1))
    assert _snapshot(database) == before
    assert CorrelatorLease(database).acquire(at(2))


def test_rebuild_applies_retention() -> None:
    database = Database(":memory:")
    feed(Correlator(database, Config().incidents), "PORT_SCAN", "203.0.113.5")
    assert rebuild_incidents(database, Config(), at(400 * 86400)).incidents == 0


def test_analyst_work_survives_a_rebuild() -> None:
    database = Database(":memory:")
    config = Config()
    live = Correlator(database, config.incidents)
    feed(live, "PORT_SCAN", "203.0.113.5", 0)
    feed(live, "PORT_SCAN", "203.0.113.6", 1)
    old = {i.actor_key: i.id for i in IncidentStore(database).list()[0]}["ip:203.0.113.5"]
    with database.transaction() as conn:
        store.set_analyst_status(conn, old, "acknowledged")
        store.set_note(conn, old, "looking into it")
        store.add_audit(conn, store.IncidentAuditEntry(at(5), "alice", "set_status", str(old), "", "ok"))
    assert rebuild_incidents(database, config, at(10)).kept == 1
    items = {i.actor_key: i for i in IncidentStore(database).list()[0]}
    kept = items["ip:203.0.113.5"]
    assert (kept.analyst_status, kept.note) == ("acknowledged", "looking into it")
    assert kept.id != old
    assert [entry.actor for entry in IncidentStore(database).audit(kept.id)] == ["alice"]
    assert items["ip:203.0.113.6"].analyst_status == "new"


def test_analyst_work_on_an_incident_that_no_longer_exists_is_dropped() -> None:
    database = Database(":memory:")
    config = Config()
    feed(Correlator(database, config.incidents), "SYN_FLOOD", "203.0.113.5", 0, "x (target 10.0.0.1)")
    with database.transaction() as conn:
        conn.execute("UPDATE incidents SET fingerprint = 'other#9', note = 'n'")
    assert rebuild_incidents(database, config, at(10)).kept == 0
