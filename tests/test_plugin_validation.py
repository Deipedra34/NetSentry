"""Tests for plugin declaration checks (src/plugins/validation.py)."""

from __future__ import annotations

import pytest

from src.plugins.api import API_VERSION
from src.plugins.loader import PluginLoadError
from src.plugins.validation import check_api_version


def test_the_current_api_version_is_accepted() -> None:
    assert check_api_version(API_VERSION) == API_VERSION


def test_a_newer_major_version_is_refused() -> None:
    expected = f"targets plugin API {API_VERSION + 1}.*provides plugin API {API_VERSION}.*a newer NetSentry"
    with pytest.raises(PluginLoadError, match=expected):
        check_api_version(API_VERSION + 1)


def test_an_older_major_version_is_refused() -> None:
    with pytest.raises(PluginLoadError, match="older NetSentry"):
        check_api_version(API_VERSION - 1)


@pytest.mark.parametrize("declared", [None, "1", 1.0, True, [1]])
def test_a_non_integer_version_is_refused(declared: object) -> None:
    with pytest.raises(PluginLoadError, match="must be a whole number"):
        check_api_version(declared)
