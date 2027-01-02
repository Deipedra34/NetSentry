"""The PDF report's Devices section (src/reports/)."""

from __future__ import annotations

from datetime import date, timezone
from typing import Any

from src.assets import store
from src.assets.models import Address, Asset
from src.database import Database
from src.reports import daily_period, report_bytes
from src.reports.data import MAX_DEVICES, collect_report_data
from src.reports.pdf import build_story
from tests.assets_helpers import mac_number
from tests.test_report_pdf import _texts

PERIOD = daily_period(date(2027, 1, 15), timezone.utc)
DURING = PERIOD.start.timestamp()
BEFORE = DURING - 5 * 86400


def database_with(*assets: Asset) -> Database:
    database = Database(":memory:")
    with database.transaction() as conn:
        for asset in assets:
            store.save_asset(conn, asset)
            assert asset.id is not None
            store.save_addresses(conn, asset.id, asset.addresses.values())
    return database


def device(number: int, first: float, state: str = "approved", **fields: Any) -> Asset:
    return Asset("eth0", mac_number(number), first, first, state=state, **fields)


def test_new_devices_and_unknown_ones() -> None:
    later = PERIOD.end.timestamp()
    data = collect_report_data(database_with(
        device(1, BEFORE), device(2, DURING, vendor="Example Inc"), device(3, BEFORE, "unknown"),
        device(4, later), device(5, DURING, "unknown"),
    ), PERIOD)
    assert [asset.mac for asset in data.devices.shown] == [mac_number(n) for n in (5, 3, 2)]
    text = " ".join(_texts(build_story(data)))
    assert "2 device(s) first seen in this period and 2 unknown device(s)" in text and "Example Inc" in text


def test_without_any_there_is_no_section() -> None:
    for database in (Database(":memory:"), database_with(device(1, BEFORE))):
        assert "Devices" not in _texts(build_story(collect_report_data(database, PERIOD)))


def test_long_lists_and_hostile_text(tmp_path: Any) -> None:
    hostile = device(0, DURING + 100, "unknown", vendor="<b>&" + "W" * 300, randomized=False)
    hostile.addresses = {ip: Address(ip, "ndp", 1.0, 1.0) for ip in (f"2001:db8:1:2:3:4:5:{n:x}" for n in range(9))}
    database = database_with(hostile, *(device(n, DURING, "unknown") for n in range(1, 60)))
    data = collect_report_data(database, PERIOD)
    assert (len(data.devices.shown), data.devices.unknown) == (MAX_DEVICES, 60)
    texts = " ".join(_texts(build_story(data)))
    assert "&lt;b&gt;&amp;WWW" in texts and "and 6 more" in texts
    assert report_bytes(database, PERIOD).startswith(b"%PDF")
