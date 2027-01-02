"""The inventory as a service: lease, flush interval, shutdown."""

from __future__ import annotations

import sqlite3
import threading
from typing import Any, Iterator, List

import pytest

from src.assets import service as service_module
from src.assets import store
from src.assets.models import Asset
from src.assets.service import AssetService, build_asset_service
from src.config import AssetsConfig, Config, MacFloodConfig
from src.database import Database
from tests.assets_helpers import ALICE, BOB, START, lookup, mac_number, packet


class Clock:
    now = START

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def database() -> Iterator[Database]:
    with Database(":memory:") as opened:
        yield opened


@pytest.fixture
def clock() -> Clock:
    return Clock()


def start(database: Database, clock: Clock, **settings: Any) -> AssetService:
    settings.setdefault("oui_paths", [])
    return AssetService(database, Config(assets=AssetsConfig(**settings)), clock, lookup)


def saved(database: Database) -> List[Asset]:
    with database.transaction() as conn:
        return store.load_assets(conn)


def test_changes_are_written_every_flush_interval(database: Database, clock: Clock) -> None:
    service = start(database, clock, flush_interval_seconds=10)
    service.observe(packet(ALICE, "192.0.2.10"))
    clock.now += 9
    service.observe(packet(BOB))
    assert saved(database) == []
    clock.now += 1
    service.observe(packet(ALICE, "192.0.2.10", at=10))
    assert [asset.mac for asset in saved(database)] == [ALICE, BOB]


def test_closing_writes_the_rest_and_frees_the_lease(database: Database, clock: Clock) -> None:
    service = start(database, clock)
    service.observe(packet(ALICE))
    service.close()
    service.close()
    assert [asset.mac for asset in saved(database)] == [ALICE] and not service.active
    service.observe(packet(BOB))
    assert start(database, clock).active and len(saved(database)) == 1


def test_only_one_writer_per_database(
    database: Database, clock: Clock, caplog: pytest.LogCaptureFixture
) -> None:
    first, second = start(database, clock), start(database, clock)
    assert first.active and not second.active
    second.observe(packet(ALICE))
    second.close()
    assert saved(database) == [] and "Another NetSentry" in caplog.text
    third = start(database, clock)
    clock.now += 200  # the first one crashed: its lease runs out
    third.observe(packet(BOB))
    assert third.active
    first.observe(packet(ALICE))
    assert not first.active


def test_silent_devices_are_marked_stale(database: Database, clock: Clock) -> None:
    service = start(database, clock, stale_after_days=1, flush_interval_seconds=10)
    service.observe(packet(ALICE))
    clock.now += 3 * 86400
    service.observe(packet(BOB, at=3 * 86400))
    assert [(asset.mac, asset.stale) for asset in saved(database)] == [(ALICE, True), (BOB, False)]


def test_a_database_error_does_not_stop_the_inventory(
    database: Database, clock: Clock, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(*_args: Any) -> None:
        raise sqlite3.OperationalError("disk full")

    service = start(database, clock, flush_interval_seconds=10)
    with monkeypatch.context() as patch:
        patch.setattr(store, "save_asset", broken)
        clock.now += 10
        service.observe(packet(ALICE))
    assert "Could not write" in caplog.text and saved(database) == []
    clock.now += 10
    service.observe(packet(ALICE))
    assert len(saved(database)) == 1


def test_capture_threads_share_one_service(database: Database, clock: Clock) -> None:
    service = start(database, clock, mac_flood=MacFloodConfig(max_new_macs=1000))

    def capture(first: int) -> None:
        for n in range(first, first + 100):
            service.observe(packet(mac_number(n), "192.0.2.10"))

    threads = [threading.Thread(target=capture, args=(n * 100,)) for n in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    service.close()
    assert len({asset.mac for asset in saved(database)}) == 400


def test_disabled_means_no_service(database: Database, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service_module, "load_oui", lambda paths: None)
    assert build_asset_service(database, Config(assets=AssetsConfig(enabled=False))) is None
    built = build_asset_service(database, Config())
    assert built is not None and built.active
    built.close()
