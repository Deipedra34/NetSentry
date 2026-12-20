"""Tests for wiring plugins into a capture run (main.py)."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, List
from unittest.mock import MagicMock, patch

import pytest

import main
from src.config import Config
from src.plugins.host import PluginHost, build_plugin_host
from tests.plugin_helpers import plugin_dir, write_plugin

__all__ = ["plugin_dir"]


def _run_capture(config: Config, order: List[str]) -> MagicMock:
    database = MagicMock()
    database.close.side_effect = lambda: order.append("database")
    sniffer = MagicMock()
    sniffer.start.side_effect = KeyboardInterrupt
    with (
        patch("main.load_config", return_value=config),
        patch("main.setup_logging"),
        patch("main.Database", return_value=database),
        patch("src.block_management.prune_block_records"),
        patch("main.GeoIPLookup"),
        patch("main.NotificationDispatcher"),
        patch("main.PcapExporter"),
        patch("main.AutoBlocker"),
        patch("main.ThreatIntelLookup"),
        patch("main.ReportScheduler") as scheduler,
        patch("main.DetectionEngine") as engine,
        patch("main.NetworkSniffer", return_value=sniffer),
        patch("main.run_web_dashboard") as web,
    ):
        scheduler.return_value.enabled = False
        assert main.main(["--web"]) == 0
    engine.web = web
    return engine


def test_plugins_off_means_no_host(tmp_path: Path) -> None:
    config = Config()
    config.database.path = str(tmp_path / "db.sqlite")
    engine = _run_capture(config, [])
    assert engine.call_args.kwargs["plugin_host"] is None
    assert engine.web.call_args.kwargs["plugin_host"] is None


def test_plugins_on_load_into_the_engine_and_dashboard(plugin_dir: Path, tmp_path: Path) -> None:
    write_plugin(plugin_dir, "abc", """
        def process_packet(self, packet):
            return None
        def teardown(self):
            ORDER.append("teardown")
    """)
    config = Config()
    config.database.path = str(tmp_path / "db.sqlite")
    config.plugins.enabled = True
    config.plugins.directory = str(plugin_dir)
    config.plugins.load = [{"name": "abc"}]
    order: List[str] = []
    import builtins

    builtins.ORDER = order  # type: ignore[attr-defined]
    try:
        engine = _run_capture(config, order)
    finally:
        del builtins.ORDER  # type: ignore[attr-defined]
    host = engine.call_args.kwargs["plugin_host"]
    assert isinstance(host, PluginHost)
    assert host.record("abc").status == "active"
    assert engine.web.call_args.kwargs["plugin_host"] is host
    assert order == ["teardown", "database"]


def test_build_plugin_host_logs_config_problems(caplog: pytest.LogCaptureFixture, plugin_dir: Path) -> None:
    config = Config()
    config.plugins.enabled = True
    config.plugins.directory = str(plugin_dir)
    config.plugins.load = [{"name": "../evil"}]
    with caplog.at_level(logging.INFO, logger="netsentry.plugins"):
        host = build_plugin_host(config)
    assert host is not None and host.records == []
    assert "is invalid and skipped" in caplog.text
    assert "names no plugins" in caplog.text


def test_build_plugin_host_is_none_when_disabled() -> None:
    assert build_plugin_host(Config()) is None


def test_a_bad_enabled_value_keeps_plugins_off(caplog: pytest.LogCaptureFixture) -> None:
    config = Config()
    config.plugins.enabled = "yes"  # type: ignore[assignment]
    with caplog.at_level(logging.ERROR, logger="netsentry.plugins"):
        assert build_plugin_host(config) is None
    assert "plugins.enabled must be true or false" in caplog.text


def test_run_web_dashboard_passes_the_host_on(in_memory_db: Any) -> None:
    host = MagicMock()
    with patch("src.web.create_app") as create_app:
        create_app.return_value.run = MagicMock()
        create_app.return_value.config = {"NETSENTRY_LIVE_STREAM": MagicMock()}
        main.run_web_dashboard(in_memory_db, Config(), blocking=True, plugin_host=host)
    assert create_app.call_args.kwargs["plugin_host"] is host
