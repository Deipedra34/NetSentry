"""Tests for the POSIX permission checks on plugin code (src/plugins/paths.py)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from src.plugins.naming import PluginRefused
from src.plugins.paths import check_permissions, locate_plugin

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")


@pytest.fixture
def plugin_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "plugins"
    directory.mkdir(mode=0o755)
    directory.chmod(0o755)
    return directory.resolve()


def _file_plugin(plugin_dir: Path, mode: int = 0o644) -> Path:
    path = plugin_dir / "abc.py"
    path.write_text("x = 1\n")
    path.chmod(mode)
    return path


def _package_plugin(plugin_dir: Path) -> Path:
    package = plugin_dir / "abc"
    (package / "sub").mkdir(parents=True)
    for path in (package, package / "sub"):
        path.chmod(0o755)
    for name in ("__init__.py", "sub/deep.py"):
        (package / name).write_text("")
        (package / name).chmod(0o644)
    return package


@posix_only
def test_a_private_file_plugin_passes(plugin_dir: Path) -> None:
    _file_plugin(plugin_dir)
    check_permissions(locate_plugin("abc", plugin_dir))


@posix_only
def test_a_private_package_plugin_passes(plugin_dir: Path) -> None:
    _package_plugin(plugin_dir)
    check_permissions(locate_plugin("abc", plugin_dir))


@posix_only
@pytest.mark.parametrize("mode", [0o775, 0o757, 0o777])
def test_a_writable_plugin_directory_is_refused(plugin_dir: Path, mode: int) -> None:
    _file_plugin(plugin_dir)
    plugin_dir.chmod(mode)
    with pytest.raises(PluginRefused, match="plugin directory 'plugins' is writable by its group or everyone"):
        check_permissions(locate_plugin("abc", plugin_dir))


@posix_only
@pytest.mark.parametrize("mode", [0o664, 0o646, 0o666])
def test_a_writable_plugin_file_is_refused(plugin_dir: Path, mode: int) -> None:
    _file_plugin(plugin_dir, mode)
    with pytest.raises(PluginRefused, match="plugins/abc.py is writable"):
        check_permissions(locate_plugin("abc", plugin_dir))


@posix_only
def test_a_writable_file_inside_a_package_is_refused(plugin_dir: Path) -> None:
    package = _package_plugin(plugin_dir)
    (package / "sub" / "deep.py").chmod(0o666)
    with pytest.raises(PluginRefused, match="plugins/abc/sub/deep.py is writable"):
        check_permissions(locate_plugin("abc", plugin_dir))


@posix_only
def test_a_writable_folder_inside_a_package_is_refused(plugin_dir: Path) -> None:
    package = _package_plugin(plugin_dir)
    (package / "sub").chmod(0o777)
    with pytest.raises(PluginRefused, match="plugins/abc/sub is writable"):
        check_permissions(locate_plugin("abc", plugin_dir))
    (package / "sub").chmod(0o755)
    package.chmod(0o775)
    with pytest.raises(PluginRefused, match="plugins/abc is writable"):
        check_permissions(locate_plugin("abc", plugin_dir))


@posix_only
def test_a_directory_owned_by_someone_else_is_refused(plugin_dir: Path) -> None:
    _file_plugin(plugin_dir)
    other = os.geteuid() + 4242
    with pytest.raises(PluginRefused, match="is owned by uid"):
        check_permissions(locate_plugin("abc", plugin_dir), euid=other)


@posix_only
def test_a_directory_owned_by_root_is_accepted(plugin_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _file_plugin(plugin_dir)
    location = locate_plugin("abc", plugin_dir)
    real_stat = Path.stat

    class RootOwned:
        def __init__(self, result: os.stat_result) -> None:
            self.st_uid = 0
            self.st_mode = result.st_mode

    def fake_stat(self: Path, *args: object, **kwargs: object) -> object:
        result = real_stat(self, *args, **kwargs)  # type: ignore[arg-type]
        return RootOwned(result) if self == plugin_dir else result

    monkeypatch.setattr(Path, "stat", fake_stat)
    check_permissions(location, euid=os.geteuid() + 4242)


def test_the_checks_are_skipped_on_windows(plugin_dir: Path) -> None:
    _file_plugin(plugin_dir)
    plugin_dir.chmod(0o777)
    try:
        check_permissions(locate_plugin("abc", plugin_dir), os_name="nt", euid=123456)
    finally:
        plugin_dir.chmod(0o755)
