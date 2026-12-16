"""The desktop app (desktop_app.py) with the live stream: its settings are
used, the server runs threaded, the stream works without any login, and it
is shut down before the database is closed when the window closes."""

from __future__ import annotations

import sys
import types
from pathlib import Path
from typing import Any, List
from unittest.mock import MagicMock, patch

import desktop_app
from src.config import AuthConfig, Config, LiveStreamConfig
from src.database import Database
from src.web import create_app
from tests.auth_helpers import FakeClock
from tests.live_stream_helpers import manual_stream, open_stream, read_events


def test_desktop_app_serves_the_live_stream(tmp_path: Path) -> None:
    config = Config()
    config.database.path = str(tmp_path / "desktop.db")
    config.logging.file = ""
    config.live_stream.max_clients = 7
    order: List[str] = []
    fake_webview: Any = types.ModuleType("webview")
    fake_webview.create_window = MagicMock()
    fake_webview.start = MagicMock(side_effect=lambda: order.append("window closed"))
    real_database = Database

    class RecordingDatabase(real_database):  # type: ignore[valid-type,misc]
        def close(self) -> None:
            order.append("database closed")
            super().close()

    created: List[Any] = []

    def make_app(*args: Any, **kwargs: Any) -> Any:
        app = create_app(*args, **kwargs)
        created.append((app, kwargs))
        hub = app.config["NETSENTRY_LIVE_STREAM"]
        original = hub.shutdown

        def shutdown(*a: Any, **k: Any) -> None:
            order.append("stream shut down")
            original(*a, **k)

        hub.shutdown = shutdown
        return app

    with (
        patch.dict(sys.modules, {"webview": fake_webview}),
        patch("desktop_app.load_config", return_value=config),
        patch("desktop_app.setup_logging"),
        patch("desktop_app.Database", RecordingDatabase),
        patch("src.web.create_app", side_effect=make_app),
        patch("desktop_app.threading.Thread") as thread,
    ):
        assert desktop_app.main(["--web-only"]) == 0

    (app, kwargs), = created
    assert kwargs["disable_auth"] is True
    assert kwargs["live_stream_config"] is config.live_stream
    assert app.config["NETSENTRY_LIVE_STREAM"].settings.max_clients == 7
    server = thread.call_args.kwargs["target"]
    with patch.object(app, "run") as run:
        server()
    assert run.call_args.kwargs["threaded"] is True
    assert run.call_args.kwargs["host"] == "127.0.0.1"
    assert order == ["window closed", "stream shut down", "database closed"]


def test_the_stream_needs_no_login_in_the_desktop_setup(in_memory_db: Database, tmp_path: Path) -> None:
    clock = FakeClock()
    app = create_app(
        in_memory_db,
        auth_config=AuthConfig(enabled=True, secret_key_path=str(tmp_path / "key")),
        disable_auth=True,
        bind_host="127.0.0.1",
        clock=clock,
        live_stream_config=LiveStreamConfig(),
    )
    manual_stream(app, clock)
    # the native window loads http://127.0.0.1:<port>/ -- a same-origin request
    response, chunks = open_stream(
        app.test_client(),
        headers={"Origin": "http://127.0.0.1:5001", "Host": "127.0.0.1:5001"},
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
    )
    try:
        assert response.status_code == 200
        assert read_events(chunks, 1)[0].event == "hello"
    finally:
        response.close()
    page = app.test_client().get("/").get_data(as_text=True)
    assert 'id="live-panel"' in page and 'id="live-panel" hidden' not in page
    assert "Sign out" not in page
