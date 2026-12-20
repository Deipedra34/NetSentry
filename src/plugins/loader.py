"""Imports a plugin from the bytes that were hashed, and nothing else.

import_plugin() compiles the verified bytes read by
src/plugins/hashing.py and executes them as the module
netsentry_plugin_<name>. It never touches sys.path, never searches for
code, and leaves nothing behind in sys.modules when the import fails --
whatever the failure, SystemExit and other BaseExceptions included (only
KeyboardInterrupt is passed on, so Ctrl+C still stops NetSentry).
"""

from __future__ import annotations

import importlib.abc
import importlib.util
import logging
import sys
import unicodedata
from types import ModuleType
from typing import Dict, Optional

from src.plugins.naming import module_name
from src.plugins.paths import PluginLocation

logger = logging.getLogger("netsentry.plugins")


class PluginLoadError(Exception):
    """A plugin's code ran (or was about to) and failed, or its contents
    are unusable. The message is a short plain-text reason, never a
    traceback."""


def short_reason(exc: BaseException) -> str:
    """"ValueError: bad thing" on one line, at most 200 characters, with
    control characters removed -- for logs, the CLI and the dashboard."""
    if isinstance(exc, SyntaxError):
        text = f"SyntaxError: {exc.msg} (line {exc.lineno})"
    else:
        detail = str(exc)
        text = f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__
    text = "".join(" " if unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") else c for c in text)
    return " ".join(text.split())[:200]


class _VerifiedLoader(importlib.abc.Loader):
    """Executes one file's verified bytes as a module."""

    def __init__(self, data: bytes, filename: str) -> None:
        self._data = data
        self._filename = filename

    def create_module(self, spec: importlib.machinery.ModuleSpec) -> Optional[ModuleType]:
        return None  # the default module object

    def exec_module(self, module: ModuleType) -> None:
        code = compile(self._data, self._filename, "exec", dont_inherit=True)
        # bandit B102: running the administrator's allowlisted, verified
        # plugin code is the whole point of the plugin loader
        exec(code, module.__dict__)  # nosec B102


def _remove_modules(name: str) -> None:
    """Drops name and its submodules from sys.modules."""
    for key in [k for k in sys.modules if k == name or k.startswith(name + ".")]:
        del sys.modules[key]


def _import_file(name: str, location: PluginLocation, sources: Dict[str, bytes]) -> ModuleType:
    loader = _VerifiedLoader(sources[location.relative(location.root)], location.display)
    spec = importlib.util.spec_from_loader(name, loader, origin=location.display)
    assert spec is not None  # nosec B101 - spec_from_loader only returns None without a loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


def import_plugin(location: PluginLocation, sources: Dict[str, bytes]) -> ModuleType:
    """Imports the plugin at location from sources (its verified bytes) as
    netsentry_plugin_<name> and returns the module. Raises PluginLoadError
    with a short reason if anything goes wrong; the traceback is logged at
    debug level only."""
    name = module_name(location.name)
    if name in sys.modules:
        raise PluginLoadError(f"a module named {name} is already loaded")
    try:
        return _import_file(name, location, sources)
    except KeyboardInterrupt:
        _remove_modules(name)
        raise
    except BaseException as exc:  # noqa: BLE001 - plugin code may raise anything, even SystemExit
        _remove_modules(name)
        logger.debug("Importing plugin %s failed", location.name, exc_info=True)
        raise PluginLoadError(f"import failed: {short_reason(exc)}") from None
