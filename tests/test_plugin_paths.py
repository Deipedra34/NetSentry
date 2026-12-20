"""Tests for plugin path resolution (src/plugins/paths.py)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from src.plugins import paths
from src.plugins.naming import PluginRefused
from src.plugins.paths import locate_plugin, resolve_directory

needs_symlinks = pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")


@pytest.fixture
def plugin_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "plugins"
    directory.mkdir()
    return directory.resolve()


def test_a_single_file_plugin_is_found(plugin_dir: Path) -> None:
    (plugin_dir / "abc.py").write_text("x = 1\n")
    location = locate_plugin("abc", plugin_dir)
    assert location.kind == "file"
    assert location.files == (plugin_dir / "abc.py",)
    assert location.display == "plugins/abc.py"
    assert location.relative(location.root) == "abc.py"


def test_a_package_plugin_lists_its_python_files_sorted(plugin_dir: Path) -> None:
    package = plugin_dir / "abc"
    (package / "sub").mkdir(parents=True)
    (package / "__init__.py").write_text("")
    (package / "rules.py").write_text("")
    (package / "sub" / "deep.py").write_text("")
    (package / "notes.txt").write_text("not code")
    (package / "__pycache__").mkdir()
    (package / "__pycache__" / "cached.py").write_text("")
    location = locate_plugin("abc", plugin_dir)
    assert location.kind == "package"
    assert location.display == "plugins/abc/"
    assert [location.relative(f) for f in location.files] == ["__init__.py", "rules.py", "sub/deep.py"]


def test_a_missing_plugin_is_refused(plugin_dir: Path) -> None:
    with pytest.raises(PluginRefused, match="neither plugins/abc.py nor plugins/abc/ exists"):
        locate_plugin("abc", plugin_dir)


def test_file_and_package_with_the_same_name_are_ambiguous(plugin_dir: Path) -> None:
    (plugin_dir / "abc.py").write_text("")
    (plugin_dir / "abc").mkdir()
    with pytest.raises(PluginRefused, match="keep only one"):
        locate_plugin("abc", plugin_dir)


def test_a_package_needs_init(plugin_dir: Path) -> None:
    (plugin_dir / "abc").mkdir()
    with pytest.raises(PluginRefused, match="no __init__.py"):
        locate_plugin("abc", plugin_dir)


def test_a_folder_named_like_a_file_plugin_is_refused(plugin_dir: Path) -> None:
    (plugin_dir / "abc.py").mkdir()
    with pytest.raises(PluginRefused, match="not a regular file"):
        locate_plugin("abc", plugin_dir)


@pytest.mark.parametrize("name", ["../abc", "abc/../../x", "/etc/passwd", "a.b"])
def test_traversal_names_never_reach_the_file_system(plugin_dir: Path, name: str) -> None:
    with pytest.raises(PluginRefused, match="invalid plugin name"):
        locate_plugin(name, plugin_dir)


def test_too_many_package_files_are_refused(plugin_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(paths, "MAX_PACKAGE_FILES", 2)
    package = plugin_dir / "abc"
    package.mkdir()
    for name in ("__init__.py", "a.py", "b.py"):
        (package / name).write_text("")
    with pytest.raises(PluginRefused, match="more than 2"):
        locate_plugin("abc", plugin_dir)


@needs_symlinks
def test_a_symlinked_plugin_file_is_refused_even_inside(plugin_dir: Path) -> None:
    (plugin_dir / "real_one.py").write_text("")
    (plugin_dir / "abc.py").symlink_to(plugin_dir / "real_one.py")
    with pytest.raises(PluginRefused, match="is a symlink"):
        locate_plugin("abc", plugin_dir)


@needs_symlinks
def test_a_symlink_pointing_outside_is_refused(plugin_dir: Path, tmp_path: Path) -> None:
    (tmp_path / "evil.py").write_text("")
    (plugin_dir / "abc.py").symlink_to(tmp_path / "evil.py")
    with pytest.raises(PluginRefused, match="symlink"):
        locate_plugin("abc", plugin_dir)


@needs_symlinks
def test_a_symlinked_package_is_refused(plugin_dir: Path, tmp_path: Path) -> None:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "__init__.py").write_text("")
    (plugin_dir / "abc").symlink_to(tmp_path / "pkg", target_is_directory=True)
    with pytest.raises(PluginRefused, match="is a symlink"):
        locate_plugin("abc", plugin_dir)


@needs_symlinks
def test_symlinks_inside_a_package_are_refused(plugin_dir: Path, tmp_path: Path) -> None:
    package = plugin_dir / "abc"
    package.mkdir()
    (package / "__init__.py").write_text("")
    (tmp_path / "evil.py").write_text("")
    (package / "helper.py").symlink_to(tmp_path / "evil.py")
    with pytest.raises(PluginRefused, match="symlink"):
        locate_plugin("abc", plugin_dir)


@needs_symlinks
def test_a_symlinked_folder_inside_a_package_is_refused(plugin_dir: Path, tmp_path: Path) -> None:
    package = plugin_dir / "abc"
    package.mkdir()
    (package / "__init__.py").write_text("")
    (tmp_path / "outside").mkdir()
    (package / "sub").symlink_to(tmp_path / "outside", target_is_directory=True)
    with pytest.raises(PluginRefused, match="symlinked folder"):
        locate_plugin("abc", plugin_dir)


def test_the_plugin_directory_is_resolved(tmp_path: Path) -> None:
    (tmp_path / "plugins").mkdir()
    assert resolve_directory(tmp_path / "plugins" / ".." / "plugins", cwd=tmp_path) == (tmp_path / "plugins").resolve()


def test_a_missing_plugin_directory_is_refused(tmp_path: Path) -> None:
    with pytest.raises(PluginRefused, match="does not exist"):
        resolve_directory(tmp_path / "nope", cwd=tmp_path)


def test_a_file_as_plugin_directory_is_refused(tmp_path: Path) -> None:
    (tmp_path / "plugins").write_text("")
    with pytest.raises(PluginRefused, match="is not a folder"):
        resolve_directory(tmp_path / "plugins", cwd=tmp_path)


@pytest.mark.parametrize("directory", [".", "./", "sub/.."])
def test_the_working_directory_is_never_the_plugin_directory(tmp_path: Path, directory: str) -> None:
    (tmp_path / "sub").mkdir()
    with pytest.raises(PluginRefused, match="working directory"):
        resolve_directory(tmp_path / directory, cwd=tmp_path)


def test_messages_name_only_the_plugin_directory(plugin_dir: Path) -> None:
    with pytest.raises(PluginRefused) as caught:
        locate_plugin("abc", plugin_dir)
    assert str(plugin_dir.parent) not in str(caught.value)
