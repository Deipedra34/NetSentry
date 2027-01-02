"""The device commands of main.py (src/assets/cli.py)."""

from __future__ import annotations

from pathlib import Path
from typing import Iterator, List
from unittest.mock import patch

import pytest

import main
from src.assets import admin, store
from src.assets.models import Asset
from src.database import Database
from tests.assets_helpers import ALICE, BOB, START
from tests.test_assets_api import fill


@pytest.fixture(autouse=True)
def no_capture() -> Iterator[None]:
    with patch("main.NetworkSniffer") as sniffer, patch("main.setup_logging"):
        yield
        sniffer.assert_not_called()


@pytest.fixture()
def config(tmp_path: Path) -> Path:
    """Three devices: the router (approved), Alice (unknown), Bob (ignored)."""
    path = tmp_path / "config.yaml"
    path.write_text(f"database:\n  path: '{(tmp_path / 'netsentry.db').as_posix()}'\n", encoding="utf-8")
    with Database(tmp_path / "netsentry.db") as database:
        fill(database)
    return path


def run(config: Path, *args: str) -> int:
    return main.main(["-c", str(config), *args])


def assets(config: Path) -> List[Asset]:
    with Database(config.parent / "netsentry.db") as database, database.transaction() as conn:
        return store.load_assets(conn)


def test_list(config: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(config, "--list-devices", "--limit", "2") == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 3 and "approved" in lines[0] and "Example Inc" in lines[0]
    assert ALICE in lines[1] and "fe80::a" in lines[1] and lines[2].startswith("1 more")
    assert run(config, "--list-devices", "--state", "ignored") == 0
    assert BOB in capsys.readouterr().out
    with Database(config.parent / "netsentry.db") as database:
        admin.approve_all(database, "cli")
    assert run(config, "--list-devices", "--state", "unknown") == 0
    assert capsys.readouterr().out == "No devices.\n"


def test_show(config: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with Database(config.parent / "netsentry.db") as database:
        admin.set_label(database, 2, "Laptop", "alice")
        admin.set_note(database, 2, "two\nlines", "alice")
        with database.transaction() as conn:
            conn.execute("UPDATE assets SET hostname = 'x\x1b[31m', os_hint = 'Windows', os_confidence = 'low'")
            store.save_asset(conn, Asset("eth1", ALICE, START, START))
    assert run(config, "--show-device", ALICE.upper().replace(":", "-")) == 0
    out = capsys.readouterr().out
    for text in (
        "on eth0\n", "on eth1\n", "Label:     Laptop", "fe80::a, from ndp", "also used by another device", "tcp/443, 2",
        "Note:      two", "Windows (low confidence, a guess)", "alice  set_label",
    ):
        assert text in out, text
    assert "\x1b" not in out


@pytest.mark.parametrize("args, message", [
    (["--show-device", "nonsense"], "not a MAC address"),
    (["--show-device", "00:00:00:00:00:99"], "no device"),
    (["--state", "unknown"], "--state only applies"),
    (["--list-devices", "--limit", "0"], "at least 1"),
    (["--show-device", ALICE, "--limit", "3"], "--limit"),
])
def test_errors(config: Path, args: List[str], message: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(config, *args) == 1
    assert message in capsys.readouterr().err


def audit(config: Path) -> List[str]:
    with Database(config.parent / "netsentry.db") as database, database.transaction() as conn:
        return [f"{row[0]} {row[1]}" for row in conn.execute("SELECT actor, action FROM asset_audit")]


def test_approve_one(config: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(config, "--approve-device", BOB) == 0
    assert capsys.readouterr().out == f"{BOB} on eth0.20 is approved.\n"
    assert [asset.state for asset in assets(config)] == ["approved", "unknown", "approved"]
    assert assets(config)[2].approved_by == "cli" and audit(config) == ["cli approve"]
    assert run(config, "--approve-device", "00:00:00:00:00:99") == 1


def test_approve_all(config: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(config, "--approve-all-devices") == 0
    assert capsys.readouterr().out == "1 device(s) approved.\n"
    assert [asset.state for asset in assets(config)] == ["approved", "approved", "ignored"]
    assert audit(config) == ["cli approve_all"]


def test_export(config: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with Database(config.parent / "netsentry.db") as database:
        admin.set_label(database, 2, "=1+1", "alice")
    path = tmp_path / "devices.csv"
    assert run(config, "--export-devices", str(path)) == 0
    content = path.read_text(encoding="utf-8")
    assert content.count(ALICE) == 1 and "'=1+1" in content and "3 device(s)" in capsys.readouterr().out
    path.write_text("mine", encoding="utf-8")
    assert run(config, "--export-devices", str(path)) == 1
    assert path.read_text(encoding="utf-8") == "mine" and "already exists" in capsys.readouterr().err
    assert run(config, "--export-devices", str(tmp_path / "no" / "x.csv")) == 1
    assert "could not write" in capsys.readouterr().err
