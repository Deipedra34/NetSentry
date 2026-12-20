"""Where a plugin's code may come from: plugins.directory, and nowhere else.

locate_plugin() turns a validated name into the plugin's file
(<name>.py) or package (<name>/ with __init__.py) and refuses anything
that could make NetSentry read code from somewhere else: symlinked plugin
files or folders, real paths outside the plugin directory, and the
working directory used as the plugin directory. Reasons only ever name
paths relative to the plugin directory.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Set, Tuple

from src.plugins.naming import PluginRefused, validate_name

# a package plugin may hold at most this many .py files
MAX_PACKAGE_FILES = 200
# folders inside a package that are never plugin code
_SKIPPED_FOLDERS = {"__pycache__"}


@dataclass(frozen=True)
class PluginLocation:
    """A plugin's code on disk. directory is the resolved plugin directory,
    root the plugin's file or package folder, files every .py file of it
    (just root for a single file), all resolved and inside directory."""

    name: str
    directory: Path
    kind: str  # "file" or "package"
    root: Path
    files: Tuple[Path, ...]

    def relative(self, path: Path) -> str:
        """path relative to the package folder (a single file: its name),
        with forward slashes -- what the package hash and module names
        are built from."""
        if self.kind == "file":
            return path.name
        return path.relative_to(self.root).as_posix()

    @property
    def display(self) -> str:
        """The plugin as messages show it, e.g. "plugins/telnet_watch.py"."""
        suffix = ".py" if self.kind == "file" else "/"
        return f"{self.directory.name}/{self.name}{suffix}"


def _inside(path: Path, directory: Path) -> bool:
    """True if path lies strictly inside directory (both resolved)."""
    return path != directory and directory in path.parents


def resolve_directory(directory: str | os.PathLike[str], cwd: Optional[Path] = None) -> Path:
    """The plugin directory, resolved. Raises PluginRefused if it doesn't
    exist, isn't a folder, or is the working directory itself (so plugins
    can never be picked up from wherever NetSentry was started)."""
    shown = Path(directory).name or str(directory)
    try:
        resolved = Path(directory).resolve(strict=True)
    except (OSError, RuntimeError):
        raise PluginRefused(f"the plugin directory {shown!r} does not exist") from None
    if not resolved.is_dir():
        raise PluginRefused(f"the plugin directory {shown!r} is not a folder")
    working = (cwd or Path.cwd()).resolve()
    if resolved == working:
        raise PluginRefused("the plugin directory must not be the working directory itself; use a subfolder")
    return resolved


def _checked_file(path: Path, directory: Path, shown: str) -> Path:
    if path.is_symlink():
        raise PluginRefused(f"{shown} is a symlink; plugin files must be real files")
    real = path.resolve()
    if not _inside(real, directory):
        raise PluginRefused(f"{shown} is outside the plugin directory")
    if not real.is_file():
        raise PluginRefused(f"{shown} is not a regular file")
    return real


def _package_files(root: Path, directory: Path, shown: str) -> List[Path]:
    """Every .py file of a package folder, refusing symlinks anywhere."""
    files: List[Path] = []
    for current, folders, names in os.walk(root, followlinks=False):
        here = Path(current)
        for folder in list(folders):
            if (here / folder).is_symlink():
                raise PluginRefused(f"{shown} contains a symlinked folder; plugin folders must be real folders")
            if folder in _SKIPPED_FOLDERS:
                folders.remove(folder)
        folders.sort()
        for name in sorted(names):
            if not name.endswith(".py"):
                continue
            relative = (here / name).relative_to(root).as_posix()
            files.append(_checked_file(here / name, directory, f"{shown}{relative}"))
            if len(files) > MAX_PACKAGE_FILES:
                raise PluginRefused(f"{shown} has more than {MAX_PACKAGE_FILES} .py files")
    return sorted(files)


def locate_plugin(name: str, directory: Path) -> PluginLocation:
    """The code of plugin `name` in the (resolved) plugin directory.
    Raises PluginRefused with the reason if it is missing, ambiguous or
    breaks a path rule."""
    validate_name(name)
    folder = directory.name
    file_path = directory / f"{name}.py"
    package_path = directory / name
    has_file = os.path.lexists(file_path)
    has_package = os.path.lexists(package_path)
    if has_file and has_package:
        raise PluginRefused(f"both {folder}/{name}.py and {folder}/{name}/ exist; keep only one")
    if has_file:
        real = _checked_file(file_path, directory, f"{folder}/{name}.py")
        return PluginLocation(name, directory, "file", real, (real,))
    if has_package:
        shown = f"{folder}/{name}/"
        if package_path.is_symlink():
            raise PluginRefused(f"{shown} is a symlink; plugin folders must be real folders")
        root = package_path.resolve()
        if not _inside(root, directory) or not root.is_dir():
            raise PluginRefused(f"{shown} is not a folder inside the plugin directory")
        if not os.path.lexists(root / "__init__.py"):
            raise PluginRefused(f"{shown} has no __init__.py")
        return PluginLocation(name, directory, "package", root, tuple(_package_files(root, directory, shown)))
    raise PluginRefused(f"neither {folder}/{name}.py nor {folder}/{name}/ exists")


def _writable_by_others(mode: int) -> bool:
    return bool(mode & (stat.S_IWGRP | stat.S_IWOTH))


def check_permissions(
    location: PluginLocation,
    os_name: str = os.name,
    euid: Optional[int] = None,
) -> None:
    """POSIX only: refuses a plugin directory not owned by the current user
    or root, or writable by its group or everyone, and plugin files and
    package folders writable by their group or everyone -- anyone who can
    write there could make NetSentry run their code. Skipped on Windows,
    where mode bits don't describe the ACLs (docs/plugins.md)."""
    if os_name == "nt":
        return
    user = os.geteuid() if euid is None else euid  # type: ignore[attr-defined,unused-ignore]
    folder = location.directory.name
    directory = location.directory.stat()
    if directory.st_uid not in (user, 0):
        raise PluginRefused(
            f"the plugin directory {folder!r} is owned by uid {directory.st_uid}, not by NetSentry's user "
            f"(uid {user}) or root"
        )
    if _writable_by_others(directory.st_mode):
        raise PluginRefused(
            f"the plugin directory {folder!r} is writable by its group or everyone; run: chmod go-w {folder}"
        )
    folders: Set[Path] = set()
    if location.kind == "package":
        for path in location.files:
            folders.update(parent for parent in path.parents if location.root in parent.parents)
        folders.add(location.root)
    for path in sorted(folders) + list(location.files):
        if _writable_by_others(path.lstat().st_mode):
            shown = f"{folder}/{path.relative_to(location.directory).as_posix()}"
            raise PluginRefused(f"{shown} is writable by its group or everyone; run: chmod go-w {shown}")
