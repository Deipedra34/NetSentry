"""Inventory events never lead to a block."""

from __future__ import annotations

from typing import Any, List

import pytest

from src.auto_block import AutoBlocker
from src.config import AutoBlockConfig, Config
from src.database import Database, Event


@pytest.mark.parametrize("event_type, blocked", [("NEW_DEVICE", 0), ("MAC_FLOODING", 0), ("PORT_SCAN", 1)])
def test_never_blocked_even_with_a_public_address(
    event_type: str, blocked: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    commands: List[Any] = []
    config = Config(auto_block=AutoBlockConfig(enabled=True, dry_run=False, min_severity="low"))
    with Database(":memory:") as database:
        blocker = AutoBlocker(config, database)
        monkeypatch.setattr("src.auto_block.platform.system", lambda: "Linux")
        monkeypatch.setattr(blocker, "_run_command", lambda command: commands.append(command) or True)
        blocker.maybe_block(Event(event_type, "45.33.12.9", "details", severity="critical"))
        assert len(commands) == blocked == len(database.get_blocked_ips())
