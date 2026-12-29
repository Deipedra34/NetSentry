"""The desktop app correlates incidents like a main.py capture run."""

from __future__ import annotations

import sys
import types
from pathlib import Path
from typing import Any, List
from unittest.mock import MagicMock, patch

import pytest

import desktop_app
from src.config import Config
from src.database import Database


def _lease_rows(path: Path) -> int:
    with Database(path) as database, database.transaction() as conn:
        return int(conn.execute("SELECT COUNT(*) FROM incident_lease").fetchone()[0])


@pytest.mark.parametrize("args, held", [([], 1), (["--web-only"], 0)])
def test_the_correlator_runs_while_capturing(tmp_path: Path, args: List[str], held: int) -> None:
    config = Config()
    config.database.path = str(tmp_path / "desktop.db")
    config.logging.file = ""
    config.incidents.window_seconds = 1  # clamped at startup
    path = Path(config.database.path)
    seen: List[int] = []
    webview: Any = types.ModuleType("webview")
    webview.create_window = MagicMock()
    webview.start = lambda: seen.append(_lease_rows(path))
    with (
        patch.dict(sys.modules, {"webview": webview}),
        patch("desktop_app.load_config", return_value=config),
        patch("desktop_app.setup_logging"),
        patch("desktop_app.NetworkSniffer"),
        patch("desktop_app.threading.Thread"),
    ):
        assert desktop_app.main(args) == 0
    assert seen == [held]
    assert _lease_rows(path) == 0
    assert config.incidents.window_seconds == 10
