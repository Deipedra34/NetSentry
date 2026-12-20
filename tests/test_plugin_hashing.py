"""Tests for plugin code hashing and pins (src/plugins/hashing.py)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from src.plugins import hashing
from src.plugins.hashing import file_hash, read_sources
from src.plugins.naming import PluginRefused
from src.plugins.paths import locate_plugin

CODE = b"from src.plugins.api import BasePlugin\n"


@pytest.fixture
def plugin_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "plugins"
    directory.mkdir()
    return directory.resolve()


def test_a_file_hash_is_the_plain_sha256(plugin_dir: Path) -> None:
    (plugin_dir / "abc.py").write_bytes(CODE)
    sources = read_sources(locate_plugin("abc", plugin_dir))
    assert sources == {"abc.py": CODE}
    assert file_hash(sources["abc.py"]) == hashlib.sha256(CODE).hexdigest()


def test_any_change_changes_the_hash() -> None:
    assert file_hash(CODE) != file_hash(CODE + b" ")
    assert file_hash(CODE) != file_hash(CODE.replace(b"\n", b"\r\n"))


def test_an_oversized_file_is_refused(plugin_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hashing, "MAX_FILE_BYTES", 10)
    (plugin_dir / "abc.py").write_bytes(b"x" * 11)
    with pytest.raises(PluginRefused, match="larger than 10 bytes"):
        read_sources(locate_plugin("abc", plugin_dir))


def test_an_unreadable_file_is_refused(plugin_dir: Path) -> None:
    (plugin_dir / "abc.py").write_bytes(CODE)
    location = locate_plugin("abc", plugin_dir)
    (plugin_dir / "abc.py").unlink()
    with pytest.raises(PluginRefused, match="could not be read"):
        read_sources(location)
