"""Tests for PluginState, the plugins' small persistent store."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from src.plugins.api import PluginState


def test_values_round_trip_through_save_and_load(tmp_path: Path) -> None:
    state = PluginState(tmp_path / "abc")
    state.set("seen", ["192.0.2.1|23"])
    state.set("count", 3)
    assert state.get("count") == 3
    state.save()
    again = PluginState(tmp_path / "abc")
    assert again.get("seen") == ["192.0.2.1|23"]
    assert sorted(again.keys()) == ["count", "seen"]


def test_get_returns_a_copy(tmp_path: Path) -> None:
    state = PluginState(tmp_path)
    state.set("items", [1])
    state.get("items").append(2)
    assert state.get("items") == [1]


def test_missing_keys_give_the_default(tmp_path: Path) -> None:
    assert PluginState(tmp_path).get("nope", "fallback") == "fallback"


def test_delete(tmp_path: Path) -> None:
    state = PluginState(tmp_path)
    state.set("a", 1)
    before = state.size
    state.delete("a")
    state.delete("a")
    assert state.get("a") is None
    assert state.size < before


@pytest.mark.parametrize("key", ["", 5, "k" * 129])
def test_bad_keys_are_refused(tmp_path: Path, key: object) -> None:
    with pytest.raises(ValueError, match="state keys"):
        PluginState(tmp_path).set(key, 1)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", [object(), {1, 2}, float("nan")])
def test_values_must_be_plain_json(tmp_path: Path, value: object) -> None:
    with pytest.raises(ValueError, match="plain JSON"):
        PluginState(tmp_path).set("k", value)


def test_the_store_is_size_capped(tmp_path: Path) -> None:
    state = PluginState(tmp_path, max_bytes=100)
    state.set("a", "x" * 50)
    with pytest.raises(ValueError, match="capped at 100 bytes"):
        state.set("b", "y" * 60)
    state.set("a", "z" * 10)  # replacing a value frees its space
    state.set("b", "y" * 50)
    assert state.size <= 100


def test_nothing_is_written_until_save_and_only_when_changed(tmp_path: Path) -> None:
    directory = tmp_path / "abc"
    state = PluginState(directory)
    state.save()
    assert not directory.exists()
    state.set("a", 1)
    assert not directory.exists()
    state.save()
    assert json.loads((directory / "state.json").read_text()) == {"a": 1}
    assert not (directory / "state.json.tmp").exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_the_folder_and_file_are_private(tmp_path: Path) -> None:
    state = PluginState(tmp_path / "abc")
    state.set("a", 1)
    state.save()
    assert (tmp_path / "abc").stat().st_mode & 0o077 == 0
    assert (tmp_path / "abc" / "state.json").stat().st_mode & 0o077 == 0


@pytest.mark.parametrize("content", ["not json", "[1, 2]"])
def test_a_broken_file_starts_empty(tmp_path: Path, content: str) -> None:
    (tmp_path / "state.json").write_text(content)
    assert PluginState(tmp_path).keys() == []


def test_an_oversized_file_starts_empty(tmp_path: Path) -> None:
    (tmp_path / "state.json").write_text(json.dumps({"a": "x" * 200}))
    assert PluginState(tmp_path, max_bytes=100).keys() == []


def test_bad_keys_in_the_file_are_skipped(tmp_path: Path) -> None:
    (tmp_path / "state.json").write_text(json.dumps({"k" * 200: 1, "ok": 2}))
    assert PluginState(tmp_path).keys() == ["ok"]


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_a_symlinked_state_file_is_ignored(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere.json"
    target.write_text(json.dumps({"a": 1}))
    (tmp_path / "abc").mkdir()
    (tmp_path / "abc" / "state.json").symlink_to(target)
    assert PluginState(tmp_path / "abc").keys() == []
