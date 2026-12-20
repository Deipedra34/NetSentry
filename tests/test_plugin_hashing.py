"""Tests for plugin code hashing and pins (src/plugins/hashing.py)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from src.plugins import hashing
from src.plugins.hashing import file_hash, package_hash, plugin_hash, read_sources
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


def _package(plugin_dir: Path, files: dict) -> None:
    for relative, data in files.items():
        path = plugin_dir / "abc" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def test_a_package_hash_follows_the_documented_framing(plugin_dir: Path) -> None:
    _package(plugin_dir, {"__init__.py": b"from . import rules\n", "rules.py": b"X = 1\n", "notes.txt": b"ignored"})
    location = locate_plugin("abc", plugin_dir)
    sources = read_sources(location)
    assert sorted(sources) == ["__init__.py", "rules.py"]
    expected = hashlib.sha256()
    for name in ("__init__.py", "rules.py"):
        expected.update(name.encode() + b"\0" + len(sources[name]).to_bytes(8, "big") + sources[name])
    assert package_hash(sources) == expected.hexdigest()
    assert plugin_hash(location, sources) == expected.hexdigest()


def test_the_package_hash_does_not_depend_on_dict_order() -> None:
    assert package_hash({"a.py": b"1", "b.py": b"2"}) == package_hash({"b.py": b"2", "a.py": b"1"})


def test_moving_bytes_between_files_changes_the_package_hash() -> None:
    assert package_hash({"a.py": b"12", "b.py": b""}) != package_hash({"a.py": b"1", "b.py": b"2"})
    assert package_hash({"a.py": b"1"}) != package_hash({"b.py": b"1"})


def test_adding_or_renaming_a_file_changes_the_package_hash(plugin_dir: Path) -> None:
    _package(plugin_dir, {"__init__.py": b""})
    before = plugin_hash(locate_plugin("abc", plugin_dir), read_sources(locate_plugin("abc", plugin_dir)))
    _package(plugin_dir, {"extra.py": b""})
    after = plugin_hash(locate_plugin("abc", plugin_dir), read_sources(locate_plugin("abc", plugin_dir)))
    assert before != after


def test_plugin_hash_of_a_single_file(plugin_dir: Path) -> None:
    (plugin_dir / "abc.py").write_bytes(CODE)
    location = locate_plugin("abc", plugin_dir)
    assert plugin_hash(location, read_sources(location)) == hashlib.sha256(CODE).hexdigest()
