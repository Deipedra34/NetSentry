"""Tests for how main.py serves the live stream: a threaded server, the
live_stream settings passed through, and open streams ended on shutdown."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock, patch

import pytest

import main
from src.config import Config
from src.database import Database
from src.web import create_app


@pytest.fixture(autouse=True)
def _no_leftover_dashboards() -> Any:
    yield
    main._background_dashboards.clear()


def test_blocking_dashboard_runs_threaded_and_stops_the_stream() -> None:
    config = Config()
    with patch("src.web.create_app") as create_app_mock:
        main.run_web_dashboard(MagicMock(), config, blocking=True)
    app = create_app_mock.return_value
    assert app.run.call_args.kwargs["threaded"] is True
    assert create_app_mock.call_args.kwargs["live_stream_config"] is config.live_stream
    app.config.get.assert_called_with("NETSENTRY_LIVE_STREAM")
    app.config.get.return_value.shutdown.assert_called_once()


def test_blocking_dashboard_stops_the_stream_even_if_the_server_fails() -> None:
    with patch("src.web.create_app") as create_app_mock:
        app = create_app_mock.return_value
        app.run.side_effect = OSError("address in use")
        with pytest.raises(OSError):
            main.run_web_dashboard(MagicMock(), Config(), blocking=True)
    app.config.get.return_value.shutdown.assert_called_once()


def test_background_dashboard_runs_threaded_and_is_stopped_by_main() -> None:
    with patch("src.web.create_app") as create_app_mock, patch("main.threading.Thread") as thread_mock:
        main.run_web_dashboard(MagicMock(), Config(), blocking=False)
    target = thread_mock.call_args.kwargs["target"]
    target()
    app = create_app_mock.return_value
    assert app.run.call_args.kwargs["threaded"] is True
    hub = app.config.get.return_value
    hub.shutdown.assert_not_called()
    main.stop_background_dashboards()
    hub.shutdown.assert_called_once()
    # only once, however often it's called
    main.stop_background_dashboards()
    hub.shutdown.assert_called_once()


def test_stop_live_stream_with_a_real_poller_thread(in_memory_db: Database) -> None:
    app = create_app(in_memory_db)
    hub = app.config["NETSENTRY_LIVE_STREAM"]
    hub.poller.interval_seconds = 3600  # the thread just waits for its stop flag
    subscriber, _ = hub.open()
    thread = hub.poller._thread
    assert thread is not None and thread.is_alive()
    main.stop_live_stream(app)
    assert not thread.is_alive()
    assert subscriber.close_reason == "shutdown"
    assert not hub.poller.running


def test_stop_live_stream_without_a_stream() -> None:
    app = MagicMock()
    app.config = {}
    main.stop_live_stream(app)


def test_main_ends_live_streams_before_closing_the_database(tmp_path: Any) -> None:
    order = []
    database = MagicMock()
    database.close.side_effect = lambda: order.append("database")
    sniffer = MagicMock()
    sniffer.start.side_effect = KeyboardInterrupt
    config = Config()
    config.database.path = str(tmp_path / "db.sqlite")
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
        patch("main.DetectionEngine"),
        patch("main.NetworkSniffer", return_value=sniffer),
        patch("main.run_web_dashboard"),
        patch("main.stop_background_dashboards", side_effect=lambda: order.append("streams")),
    ):
        scheduler.return_value.enabled = False
        assert main.main(["--web"]) == 0
    assert order == ["streams", "database"]
