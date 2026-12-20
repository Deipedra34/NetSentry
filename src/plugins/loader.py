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
import inspect
import logging
import sys
import unicodedata
from importlib.machinery import ModuleSpec
from types import ModuleType
from typing import Dict, Optional, Type

from src.plugins.api import BasePlugin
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

    def create_module(self, spec: ModuleSpec) -> Optional[ModuleType]:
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
    if spec is None:  # spec_from_loader only returns None without a loader
        raise PluginLoadError("could not create the module")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


class _VerifiedFinder(importlib.abc.MetaPathFinder):
    """Finds a package plugin's submodules in its verified bytes, and only
    those. On sys.meta_path only while the package is being imported, so
    every submodule must be imported then (docs/plugins.md)."""

    def __init__(self, name: str, location: PluginLocation, sources: Dict[str, bytes]) -> None:
        self._name = name
        self._location = location
        self._sources = sources

    def find_spec(self, fullname: str, path: object = None, target: object = None) -> Optional[ModuleSpec]:
        if not fullname.startswith(self._name + "."):
            return None
        relative = fullname[len(self._name) + 1:].replace(".", "/")
        for candidate, is_package in ((relative + ".py", False), (relative + "/__init__.py", True)):
            data = self._sources.get(candidate)
            if data is not None:
                loader = _VerifiedLoader(data, self._location.display + candidate)
                return importlib.util.spec_from_loader(fullname, loader, is_package=is_package)
        return None


def _import_package(name: str, location: PluginLocation, sources: Dict[str, bytes]) -> ModuleType:
    finder = _VerifiedFinder(name, location, sources)
    loader = _VerifiedLoader(sources["__init__.py"], location.display + "__init__.py")
    spec = importlib.util.spec_from_loader(name, loader, origin=location.display, is_package=True)
    if spec is None:  # spec_from_loader only returns None without a loader
        raise PluginLoadError("could not create the module")
    module = importlib.util.module_from_spec(spec)
    # no folders to search: submodules come from the finder alone
    module.__path__ = []
    sys.modules[name] = module
    sys.meta_path.insert(0, finder)
    try:
        loader.exec_module(module)
    finally:
        sys.meta_path.remove(finder)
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
        if location.kind == "package":
            return _import_package(name, location, sources)
        return _import_file(name, location, sources)
    except KeyboardInterrupt:
        _remove_modules(name)
        raise
    except BaseException as exc:  # noqa: BLE001 - plugin code may raise anything, even SystemExit
        _remove_modules(name)
        logger.debug("Importing plugin %s failed", location.name, exc_info=True)
        raise PluginLoadError(f"import failed: {short_reason(exc)}") from None


def find_plugin_class(module: ModuleType) -> Type[BasePlugin]:
    """The one BasePlugin subclass a plugin module defines (in the module
    itself or, for a package, one of its submodules). Raises
    PluginLoadError if there is none, more than one, or it is abstract."""
    name = module.__name__
    found = []
    for value in vars(module).values():
        if (
            isinstance(value, type)
            and issubclass(value, BasePlugin)
            and value is not BasePlugin
            and (value.__module__ == name or value.__module__.startswith(name + "."))
            and value not in found
        ):
            found.append(value)
    if not found:
        raise PluginLoadError("the plugin defines no BasePlugin subclass")
    if len(found) > 1:
        names = ", ".join(sorted(cls.__name__ for cls in found))[:120]
        raise PluginLoadError(f"the plugin defines more than one BasePlugin subclass ({names})")
    plugin_class = found[0]
    if inspect.isabstract(plugin_class):
        raise PluginLoadError(f"{plugin_class.__name__} does not implement process_packet")
    return plugin_class
