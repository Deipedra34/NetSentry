"""Wiring incident correlation into a capture run (main.py)."""

from __future__ import annotations

import logging
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import main
from src.config import Config
from src.database import Database
from src.incidents.service import IncidentService


def _lease_rows(path: Path) -> int:
    database = Database(path)
    with database.transaction() as conn:
        rows = conn.execute("SELECT COUNT(*) FROM incident_lease").fetchone()[0]
    database.close()
    return int(rows)


def _config(tmp_path: Path) -> Config:
    config = Config()
    config.database.path = str(tmp_path / "netsentry.db")
    config.reports.output_dir = str(tmp_path / "reports")
    config.pcap_export.output_dir = str(tmp_path / "captures")
    return config


def _run(config: Config, sniffer: MagicMock) -> MagicMock:
    with (
        patch("main.load_config", return_value=config),
        patch("main.setup_logging"),
        patch("main.NetworkSniffer", return_value=sniffer),
        patch("main.DetectionEngine") as engine,
    ):
        assert main.main([]) == 0
    return engine


def test_a_capture_run_holds_the_lease_and_releases_it(tmp_path: Path) -> None:
    config = _config(tmp_path)
    held = []

    def start() -> None:
        held.append(_lease_rows(Path(config.database.path)))
        raise KeyboardInterrupt

    sniffer = MagicMock()
    sniffer.start.side_effect = start
    engine = _run(config, sniffer)
    assert isinstance(engine.call_args.kwargs["incidents"], IncidentService)
    assert held == [1]
    assert _lease_rows(Path(config.database.path)) == 0


def test_disabled_means_no_correlator(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config.incidents.enabled = False
    sniffer = MagicMock()
    sniffer.start.side_effect = KeyboardInterrupt
    assert _run(config, sniffer).call_args.kwargs["incidents"] is None


def test_web_only_never_correlates(tmp_path: Path) -> None:
    config = _config(tmp_path)
    with (
        patch("main.load_config", return_value=config),
        patch("main.setup_logging"),
        patch("main.run_web_dashboard"),
    ):
        assert main.main(["--web-only"]) == 0
    assert _lease_rows(Path(config.database.path)) == 0


def test_bad_settings_are_reported_at_startup(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    config = _config(tmp_path)
    config.incidents.window_seconds = 1
    sniffer = MagicMock()
    sniffer.start.side_effect = KeyboardInterrupt
    with caplog.at_level(logging.WARNING, logger="netsentry"):
        _run(config, sniffer)
    assert "incidents.window_seconds must be from 10" in caplog.text
