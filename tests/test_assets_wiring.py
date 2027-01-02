"""The inventory in a capture run of main.py and the desktop app."""

from __future__ import annotations

import sys
import types
from pathlib import Path
from typing import Any, List
from unittest.mock import MagicMock, patch

import pytest

import desktop_app
import main
from src.config import Config
from src.database import Database


@pytest.fixture
def config(tmp_path: Path) -> Config:
    config = Config()
    config.database.path = str(tmp_path / "netsentry.db")
    config.reports.output_dir = str(tmp_path / "reports")
    config.pcap_export.output_dir = str(tmp_path / "captures")
    config.logging.file = ""
    config.assets.oui_paths = []
    config.assets.max_assets = 1  # clamped at startup
    return config


def leases(config: Config) -> int:
    with Database(config.database.path) as database, database.transaction() as conn:
        return int(conn.execute("SELECT COUNT(*) FROM asset_lease").fetchone()[0])


def capture(config: Config, args: List[str]) -> List[int]:
    held: List[int] = []

    def start() -> None:
        held.append(leases(config))
        raise KeyboardInterrupt

    with (
        patch("main.load_config", return_value=config),
        patch("main.setup_logging"),
        patch("main.NetworkSniffer", return_value=MagicMock(start=start)),
        patch("main.run_web_dashboard"),
    ):
        assert main.main(args) == 0
    return held


def test_a_capture_run_keeps_the_inventory(config: Config, caplog: pytest.LogCaptureFixture) -> None:
    assert capture(config, []) == [1]
    assert leases(config) == 0
    assert config.assets.max_assets == 10 and "assets.max_assets" in caplog.text


def test_disabled_or_web_only_it_is_left_alone(config: Config) -> None:
    assert capture(config, ["--web-only"]) == [] and leases(config) == 0
    config.assets.enabled = False
    assert capture(config, []) == [0]


@pytest.mark.parametrize("args, held", [([], 1), (["--web-only"], 0)])
def test_the_desktop_app(config: Config, args: List[str], held: int) -> None:
    seen: List[int] = []
    webview: Any = types.ModuleType("webview")
    webview.create_window = MagicMock()
    webview.start = lambda: seen.append(leases(config))
    with (
        patch.dict(sys.modules, {"webview": webview}),
        patch("desktop_app.load_config", return_value=config),
        patch("desktop_app.setup_logging"),
        patch("desktop_app.NetworkSniffer"),
        patch("desktop_app.threading.Thread"),
    ):
        assert desktop_app.main(args) == 0
    assert seen == [held] and leases(config) == 0
