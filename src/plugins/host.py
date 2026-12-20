"""Loads the configured plugins and runs them next to the built-in
detectors.

PluginHost.load() goes through plugins.load in order: name, path and
permission checks, hashing and the pin, import from the verified bytes,
the PluginInfo and event type checks, then setup(). Each plugin ends up
active, failed (its code or declarations failed) or refused (a policy
check said no before any of its code ran); one plugin's failure never
affects another. See docs/plugin-design.md.
"""

from __future__ import annotations

import copy
import getpass
import logging
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from src import addresses
from src.config import PluginEntryConfig, PluginsConfig
from src.plugins import registry
from src.plugins.api import AddressHelpers, BasePlugin, PluginContext, PluginState
from src.plugins.hashing import plugin_hash, read_sources, verify_pin
from src.plugins.loader import PluginLoadError, find_plugin_class, import_plugin, short_reason
from src.plugins.naming import PluginRefused
from src.plugins.paths import check_permissions, locate_plugin, resolve_directory
from src.plugins.runtime import PluginStats
from src.plugins.validation import EventTypeSpec, validate_event_types, validate_info

logger = logging.getLogger("netsentry.plugins")

ACTIVE = "active"
DISABLED = "disabled"
FAILED = "failed"
REFUSED = "refused"

# where plugin state stores live, data/plugins/<name>/ (inside the data/
# volume in Docker)
DEFAULT_STATE_ROOT = Path("data") / "plugins"

ADDRESS_HELPERS = AddressHelpers(
    parse=addresses.parse_address,
    classify=addresses.classify,
    is_private=addresses.is_private_address,
    aggregate=addresses.aggregation_prefix,
)


def _current_user() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - no user name is no reason to fail
        return "unknown"


@dataclass
class PluginRecord:
    """One configured plugin and how it's doing. reason is plain text for
    failed, refused and disabled plugins."""

    entry: PluginEntryConfig
    status: str = FAILED
    reason: str = ""
    version: str = ""
    description: str = ""
    author: str = ""
    sha256: str = ""
    pinned: bool = False
    plugin: Optional[BasePlugin] = None
    specs: Dict[str, EventTypeSpec] = field(default_factory=dict)
    state: Optional[PluginState] = None
    stats: PluginStats = field(default_factory=PluginStats)

    @property
    def name(self) -> str:
        return self.entry.name

    def summary(self) -> Dict[str, Any]:
        """What /api/plugins and --list-plugins show: never a path, a
        traceback or a config value."""
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "author": self.author,
            "status": self.status,
            "reason": self.reason,
            "pinned": self.pinned,
            "sha256": self.sha256[:12],
            "events_emitted": self.stats.events_emitted,
            "events_dropped": self.stats.events_dropped,
            "errors": self.stats.errors,
            "avg_ms_per_packet": round(self.stats.avg_ms, 4),
        }


class PluginHost:
    """The plugins of one NetSentry run."""

    def __init__(
        self,
        settings: PluginsConfig,
        entries: List[PluginEntryConfig],
        state_root: Optional[Path] = DEFAULT_STATE_ROOT,
        clock: Callable[[], float] = time.monotonic,
        perf_counter: Callable[[], float] = time.perf_counter,
        cwd: Optional[Path] = None,
    ) -> None:
        self.settings = settings
        self.records: List[PluginRecord] = [PluginRecord(entry=entry) for entry in entries]
        self._state_root = state_root
        self._clock = clock
        self._perf_counter = perf_counter
        self._cwd = cwd
        self._lock = threading.Lock()

    @property
    def active(self) -> List[PluginRecord]:
        """The plugins currently receiving packets."""
        return [record for record in self.records if record.status == ACTIVE]

    def record(self, name: str) -> Optional[PluginRecord]:
        """The record of plugin name, if it is configured."""
        return next((record for record in self.records if record.name == name), None)

    # --- loading -----------------------------------------------------------

    def load(self) -> None:
        """Loads every configured plugin (once), then logs what loaded."""
        try:
            directory = resolve_directory(self.settings.directory, self._cwd)
        except PluginRefused as exc:
            for record in self.records:
                record.status, record.reason = REFUSED, str(exc)
            directory = None
        if directory is not None:
            for record in self.records:
                self._load_one(record, directory)
        self._log_startup()

    def _load_one(self, record: PluginRecord, directory: Path) -> None:
        entry = record.entry
        try:
            location = locate_plugin(entry.name, directory)
            check_permissions(location)
            sources = read_sources(location)
            record.sha256 = plugin_hash(location, sources)
            record.pinned = verify_pin(location.display, entry.sha256, record.sha256, self.settings.require_hash)
        except PluginRefused as exc:
            record.status, record.reason = REFUSED, str(exc)
            return
        try:
            module = import_plugin(location, sources)
            plugin_class = find_plugin_class(module)
            info = validate_info(getattr(plugin_class, "info", None), entry.name)
            record.version, record.description, record.author = info.version, info.description, info.author
            record.specs = validate_event_types(entry.name, info.event_types)
            registry.register(record.specs.values(), entry.treat_as_critical, entry.allow_auto_block)
        except PluginLoadError as exc:
            record.status, record.reason = FAILED, str(exc)
            return
        try:
            plugin = plugin_class()
            record.state = None if self._state_root is None else PluginState(
                self._state_root / entry.name, logger=logging.getLogger(f"netsentry.plugin.{entry.name}")
            )
            plugin.setup(self._context(record))
        except KeyboardInterrupt:
            raise
        except BaseException as exc:  # noqa: BLE001 - plugin code may raise anything
            logger.debug("Plugin %s failed in setup", entry.name, exc_info=True)
            registry.unregister_plugin(entry.name)
            record.status, record.reason = FAILED, f"setup failed: {short_reason(exc)}"
            return
        record.plugin = plugin
        record.status, record.reason = ACTIVE, ""

    def _context(self, record: PluginRecord) -> PluginContext:
        """Exactly what the API promises, and nothing that leads back to
        NetSentry's configuration, database or engine."""
        return PluginContext(
            name=record.name,
            settings=copy.deepcopy(record.entry.config),
            logger=logging.getLogger(f"netsentry.plugin.{record.name}"),
            monotonic=time.monotonic,
            addresses=ADDRESS_HELPERS,
            state=record.state,
        )

    def _log_startup(self) -> None:
        loaded = self.active
        if loaded:
            uid = os.geteuid() if hasattr(os, "geteuid") else None
            who = _current_user() + (f", uid {uid}" if uid is not None else "")
            logger.warning(
                "PLUGINS: %d plugin(s) loaded. Plugins are trusted code: they run inside NetSentry with its "
                "full privileges (user %s) and are NOT sandboxed. Only load code you have reviewed.",
                len(loaded), who,
            )
        for record in self.records:
            if record.status == ACTIVE:
                logger.info(
                    "Plugin %s %s loaded (sha256 %s, %s)",
                    record.name, record.version, record.sha256, "pinned" if record.pinned else "NOT pinned",
                )
                if not record.pinned:
                    logger.warning(
                        "Plugin %s is not pinned to a hash: any change to its code is loaded at the next start. "
                        "Pin it with sha256: %s (python main.py --plugins-hash %s)",
                        record.name, record.sha256, record.name,
                    )
            else:
                logger.error("Plugin %s %s: %s", record.name, record.status, record.reason)
