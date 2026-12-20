"""The plugin command-line tools: --list-plugins, --plugins-hash,
--check-plugins and --new-plugin. None of them starts packet capture.
Each returns the process exit code and prints to `out`."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import IO, List, Optional

from src.config import Config, validate_plugins
from src.plugins.hashing import plugin_hash, read_sources, verify_pin
from src.plugins.naming import PluginRefused
from src.plugins.paths import check_permissions, locate_plugin, resolve_directory


def _unlisted(directory: Path, configured: List[str]) -> List[str]:
    """Plugin-looking entries of the directory that aren't in plugins.load,
    by file name only: <name>.py files and folders with an __init__.py.
    Nothing here is ever imported or read."""
    found = []
    for entry in sorted(os.listdir(directory)):
        path = directory / entry
        if entry.endswith(".py") and entry[:-3] not in configured:
            found.append(entry)
        elif path.is_dir() and entry not in configured and (path / "__init__.py").exists():
            found.append(entry + "/")
    return found


def list_plugins(config: Config, out: Optional[IO[str]] = None) -> int:
    """--list-plugins: each configured plugin with the result of the
    checks that run before any of its code does (name, path, permissions,
    hash and pin), then the files in the directory that aren't enabled.
    Imports nothing; --check-plugins imports and tests."""
    out = out or sys.stdout
    settings = config.plugins
    entries, problems = validate_plugins(settings)
    state = "enabled" if settings.enabled else "disabled (plugins.enabled is false)"
    print(f"Plugins: {state}; directory {settings.directory}", file=out)
    for problem in problems:
        print(f"  config: {problem}", file=out)
    try:
        directory: Optional[Path] = resolve_directory(settings.directory)
    except PluginRefused as exc:
        print(f"  {exc}", file=out)
        directory = None
    print("Configured (plugins.load):", file=out)
    if not entries:
        print("  none", file=out)
    for entry in entries:
        if directory is None:
            print(f"  [refused] {entry.name}: the plugin directory can't be used", file=out)
            continue
        try:
            location = locate_plugin(entry.name, directory)
            check_permissions(location)
            digest = plugin_hash(location, read_sources(location))
            pinned = verify_pin(location.display, entry.sha256, digest, settings.require_hash)
        except PluginRefused as exc:
            print(f"  [refused] {entry.name}: {exc}", file=out)
            continue
        pin = "pinned" if pinned else "NOT pinned"
        print(f"  [ready]   {entry.name}: {location.display}, sha256 {digest[:12]} ({pin})", file=out)
    if directory is not None:
        unlisted = _unlisted(directory, [entry.name for entry in entries])
        print("Not enabled (in the directory, never imported):", file=out)
        for name in unlisted or ["none"]:
            print(f"  {name}", file=out)
    print("Run --check-plugins to load and test the configured plugins.", file=out)
    return 0


def plugins_hash(config: Config, name: str, out: Optional[IO[str]] = None) -> int:
    """--plugins-hash NAME: the SHA-256 pin of a plugin in the plugin
    directory -- the same bytes and hashing the loader uses -- with the
    config.yaml lines to paste. Reads the files; runs none of the code."""
    out = out or sys.stdout
    try:
        directory = resolve_directory(config.plugins.directory)
        location = locate_plugin(name, directory)
        digest = plugin_hash(location, read_sources(location))
    except PluginRefused as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    try:
        check_permissions(location)
    except PluginRefused as exc:
        print(f"Warning: NetSentry would refuse to load it as it is: {exc}", file=sys.stderr)
    print(f"sha256 of {location.display}: {digest}", file=out)
    print("Review the code before pinning it. In config.yaml:", file=out)
    print("plugins:\n  load:", file=out)
    print(f"    - name: {name}\n      sha256: \"{digest}\"", file=out)
    return 0
