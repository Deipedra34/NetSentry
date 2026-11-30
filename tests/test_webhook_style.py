"""Tests for the shared severity colors in :mod:`src.webhooks.style`."""

from __future__ import annotations

import re

import pytest

from src.notifications import EVENT_SEVERITY, SEVERITY_LEVELS
from src.webhooks.style import SEVERITY_STYLES, severity_style


def test_every_level_has_a_style() -> None:
    assert set(SEVERITY_STYLES) == set(SEVERITY_LEVELS)
    assert {severity_style(level) for level in EVENT_SEVERITY.values()} <= set(SEVERITY_STYLES.values())


@pytest.mark.parametrize(
    ("level", "color", "slack_emoji", "teams_color"),
    [
        ("low", "#5B8DEF", ":large_blue_circle:", "Accent"),
        ("medium", "#F0A93C", ":large_yellow_circle:", "Warning"),
        ("high", "#E8630A", ":large_orange_circle:", "Attention"),
        ("critical", "#D93025", ":red_circle:", "Attention"),
    ],
)
def test_mapping(level: str, color: str, slack_emoji: str, teams_color: str) -> None:
    style = severity_style(level)
    assert (style.color, style.slack_emoji, style.teams_color) == (color, slack_emoji, teams_color)
    assert style.label == level.capitalize()


def test_colors_are_hex_and_distinct() -> None:
    colors = [style.color for style in SEVERITY_STYLES.values()]
    assert all(re.fullmatch(r"#[0-9A-F]{6}", color) for color in colors)
    assert len(set(colors)) == len(colors)


def test_teams_colors_are_adaptive_card_names() -> None:
    allowed = {"Default", "Dark", "Light", "Accent", "Good", "Warning", "Attention"}
    assert {style.teams_color for style in SEVERITY_STYLES.values()} <= allowed


def test_unknown_levels_look_like_low() -> None:
    assert severity_style("bogus") == SEVERITY_STYLES["low"]
    assert severity_style("CRITICAL") == SEVERITY_STYLES["critical"]
