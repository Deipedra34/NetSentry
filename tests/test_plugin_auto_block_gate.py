"""Tests for the allow_auto_block opt-in: plugin events reach the
auto-blocker only when allowed, and the never-block rules still win."""

from __future__ import annotations

from typing import Iterator
from unittest.mock import MagicMock

import pytest

from src.auto_block import AutoBlocker
from src.block_management import ProtectedAddresses
from src.config import Config
from src.database import Event
from src.plugins import registry
from src.plugins.validation import validate_event_types

DECLARED = {"hit": {"label": "Hit", "default_severity": "high"}}


@pytest.fixture(autouse=True)
def _types() -> Iterator[None]:
    registry.clear()
    registry.register(validate_event_types("plain_one", DECLARED).values())
    registry.register(validate_event_types("critical_only", DECLARED).values(), critical=True)
    registry.register(validate_event_types("blocker_one", DECLARED).values(), auto_block=True)
    yield
    registry.clear()


def _blocker(whitelist: list | None = None, min_severity: str = "high") -> AutoBlocker:
    config = Config()
    config.auto_block.enabled = True
    config.auto_block.dry_run = True
    config.auto_block.min_severity = min_severity
    database = MagicMock()
    database.get_active_block.return_value = None
    blocker = AutoBlocker(config, database, whitelist=whitelist, protected=ProtectedAddresses())
    blocker._apply_block = MagicMock()  # type: ignore[method-assign]
    return blocker


def _event(event_type: str, source: str = "93.184.216.34", severity: str | None = None) -> Event:
    return Event(event_type=event_type, source_ip=source, details="x", severity=severity)


def test_plugin_events_never_reach_the_blocker_by_default() -> None:
    blocker = _blocker()
    blocker.maybe_block(_event("plugin_plain_one_hit", severity="critical"))
    blocker.maybe_block(_event("plugin_unloaded_hit"))
    # critical is a separate opt-in: it does not allow blocking
    blocker.maybe_block(_event("plugin_critical_only_hit", severity="critical"))
    assert blocker._apply_block.call_count == 0  # type: ignore[attr-defined]


def test_allow_auto_block_lets_events_through() -> None:
    blocker = _blocker()
    blocker.maybe_block(_event("plugin_blocker_one_hit"))
    assert blocker._apply_block.call_count == 1  # type: ignore[attr-defined]


def test_min_severity_still_applies_to_plugin_events() -> None:
    blocker = _blocker(min_severity="critical")
    blocker.maybe_block(_event("plugin_blocker_one_hit"))
    assert blocker._apply_block.call_count == 0  # type: ignore[attr-defined]
    blocker.maybe_block(_event("plugin_blocker_one_hit", severity="critical"))
    assert blocker._apply_block.call_count == 1  # type: ignore[attr-defined]


@pytest.mark.parametrize("source", ["10.0.0.5", "192.168.1.9", "127.0.0.1", "fe80::1", "fd00::5", "::1"])
def test_private_and_local_sources_are_never_blocked(source: str) -> None:
    blocker = _blocker()
    blocker.maybe_block(_event("plugin_blocker_one_hit", source=source, severity="critical"))
    assert blocker._apply_block.call_count == 0  # type: ignore[attr-defined]


def test_whitelisted_sources_are_never_blocked() -> None:
    blocker = _blocker(whitelist=["93.184.216.0/24"])
    blocker.maybe_block(_event("plugin_blocker_one_hit", severity="critical"))
    assert blocker._apply_block.call_count == 0  # type: ignore[attr-defined]


def test_built_in_events_are_unchanged() -> None:
    blocker = _blocker()
    blocker.maybe_block(_event("SYN_FLOOD"))
    blocker.maybe_block(_event("PORT_SCAN"))  # low, below min_severity
    assert blocker._apply_block.call_count == 1  # type: ignore[attr-defined]
