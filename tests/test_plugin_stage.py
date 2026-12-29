"""The optional incident stage of a plugin event type declaration."""

from __future__ import annotations

from typing import Iterator

import pytest

from src.incidents.stages import StageTable
from src.plugins import registry
from src.plugins.loader import PluginLoadError
from src.plugins.validation import validate_event_types


@pytest.fixture(autouse=True)
def _fresh_registry() -> Iterator[None]:
    registry.clear()
    yield
    registry.clear()


def _types(**extra: object) -> dict:
    return {"hit": {"label": "Hit", "default_severity": "low", **extra}}


def test_stage_defaults_to_other() -> None:
    assert validate_event_types("demo", _types())["hit"].stage == "other"


def test_a_declared_stage_is_kept() -> None:
    assert validate_event_types("demo", _types(stage="exfiltration"))["hit"].stage == "exfiltration"


@pytest.mark.parametrize("stage", ["Exfiltration", "lateral_movement", "", 3, None, "<script>"])
def test_an_unknown_stage_is_refused(stage: object) -> None:
    with pytest.raises(PluginLoadError, match="stage must be one of"):
        validate_event_types("demo", _types(stage=stage))


def test_the_registered_stage_is_what_the_stage_table_uses() -> None:
    specs = validate_event_types("demo", _types(stage="command_and_control"))
    registry.register(specs.values())
    assert registry.lookup("plugin_demo_hit").stage == "command_and_control"
    assert StageTable().stage("plugin_demo_hit") == "command_and_control"
    # an override in config.yaml wins over the plugin's declaration
    assert StageTable({"plugin_demo_hit": "impact"}).stage("plugin_demo_hit") == "impact"
