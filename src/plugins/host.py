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
from itertools import islice
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from src import addresses
from src.config import PluginEntryConfig, PluginsConfig
from src.database import Event
from src.plugins import registry
from src.plugins.api import AddressHelpers, BasePlugin, PacketView, PluginContext, PluginState
from src.plugins.hashing import plugin_hash, read_sources, verify_pin
from src.plugins.limits import CooldownTable, EventRateLimiter
from src.plugins.loader import PluginLoadError, find_plugin_class, import_plugin, short_reason
from src.plugins.naming import PluginRefused
from src.plugins.paths import check_permissions, locate_plugin, resolve_directory
from src.plugins.runtime import CircuitBreaker, PluginStats, TimeBudget
from src.plugins.validation import (
    CheckedEvent,
    EventTypeSpec,
    InvalidEvent,
    check_event,
    validate_event_types,
    validate_info,
)
from src.utils import to_datetime

logger = logging.getLogger("netsentry.plugins")

ACTIVE = "active"
DISABLED = "disabled"
FAILED = "failed"
REFUSED = "refused"

# where plugin state stores live, data/plugins/<name>/ (inside the data/
# volume in Docker)
DEFAULT_STATE_ROOT = Path("data") / "plugins"
# events one call may return; the rest are dropped and counted
MAX_EVENTS_PER_CALL = 100
# seconds between on_tick calls, and between warnings about one plugin
TICK_INTERVAL = 1.0
WARNING_INTERVAL = 60.0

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
    budget: Optional[TimeBudget] = None
    breaker: Optional[CircuitBreaker] = None
    has_tick: bool = False
    last_warning: Optional[float] = None
    rate_limiter: Optional[EventRateLimiter] = None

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
        aggregate_prefix_length: int = addresses.DEFAULT_AGGREGATE_PREFIX_LENGTH,
        whitelist: Optional[List[str]] = None,
    ) -> None:
        self.settings = settings
        self.records: List[PluginRecord] = [PluginRecord(entry=entry) for entry in entries]
        self._state_root = state_root
        self._clock = clock
        self._perf_counter = perf_counter
        self._cwd = cwd
        self._lock = threading.Lock()
        # the active records, rebuilt when a status changes: read on every packet
        self._active: List[PluginRecord] = []
        self._last_tick: Optional[float] = None
        # public IPv6 sources share a cooldown per prefix, like the
        # built-in detectors (ipv6.aggregate_prefix_length)
        self._prefix_length = aggregate_prefix_length
        self._cooldowns = CooldownTable(settings.default_cooldown_seconds)
        # whitelisted sources are exempt from plugin events like from
        # everything else, whatever address the plugin names
        self._whitelist = addresses.parse_networks(whitelist or [], "whitelist")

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
        record.budget = TimeBudget(entry.max_avg_ms_per_packet)
        record.breaker = CircuitBreaker(entry.max_errors, entry.error_window_seconds)
        record.has_tick = type(plugin).on_tick is not BasePlugin.on_tick
        record.rate_limiter = EventRateLimiter(self.settings.max_events_per_second)
        record.status, record.reason = ACTIVE, ""
        self._active = self.active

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

    # --- running -----------------------------------------------------------

    def process_packet(self, packet: Any) -> List[Event]:
        """Runs one packet past every active plugin; returns their accepted
        events as Events. The packet is turned into one PacketView that
        every plugin shares."""
        active = self._active
        if not active:
            return []
        view = PacketView.from_packet(packet)
        events: List[Event] = []
        for record in active:
            if record.status == ACTIVE:
                events.extend(self._run(record, "process_packet", view, view.timestamp))
        return events

    def maybe_tick(self, now: float) -> List[Event]:
        """Calls on_tick(now) on the active plugins that define it, at most
        once per TICK_INTERVAL (monotonic) seconds; now is the latest
        packet's timestamp. Returns their events."""
        if not self._active:
            return []
        current = self._clock()
        if self._last_tick is not None and current - self._last_tick < TICK_INTERVAL:
            return []
        self._last_tick = current
        events: List[Event] = []
        for record in self._active:
            if record.status == ACTIVE and record.has_tick:
                events.extend(self._run(record, "on_tick", now, now))
        return events

    def _run(self, record: PluginRecord, hook: str, argument: Any, timestamp: float) -> List[Event]:
        """One call into a plugin, timed and isolated: whatever it raises is
        counted, never passed on (only KeyboardInterrupt is)."""
        plugin = record.plugin
        if plugin is None:  # only active records, which all have one, get here
            return []
        returned: List[Any] = []
        start = self._perf_counter()
        try:
            result = getattr(plugin, hook)(argument)
            if result is not None:
                returned = list(islice(result, MAX_EVENTS_PER_CALL + 1))
        except KeyboardInterrupt:
            raise
        except BaseException as exc:  # noqa: BLE001 - one plugin must never break packet processing
            self._error(record, f"{hook} raised {short_reason(exc)}", exc)
            return []
        finally:
            if hook == "process_packet":
                elapsed = self._perf_counter() - start
                record.stats.record_call(elapsed)
                reason = record.budget.record(elapsed) if record.budget is not None else None
                if reason:
                    self.disable(record.name, reason)
        if len(returned) > MAX_EVENTS_PER_CALL:
            returned = returned[:MAX_EVENTS_PER_CALL]
            record.stats.events_dropped += 1
            self._warn(record, f"{hook} returned more than {MAX_EVENTS_PER_CALL} events; the rest were dropped")
        events = []
        for item in returned:
            try:
                checked = check_event(item, record.specs)
            except InvalidEvent as exc:
                record.stats.events_dropped += 1
                self._error(record, f"invalid event dropped: {exc}")
                continue
            event = self._accept(record, checked, timestamp)
            if event is not None:
                events.append(event)
        return events

    def _accept(self, record: PluginRecord, checked: CheckedEvent, timestamp: float) -> Optional[Event]:
        """The Event for a valid plugin event, or None if the engine's limits
        hold it back."""
        if addresses.in_networks(checked.source_ip, self._whitelist):
            record.stats.events_suppressed += 1
            return None
        now = self._clock()
        source_key = addresses.aggregation_key(checked.source_ip, self._prefix_length)
        if not self._cooldowns.allow((record.name, checked.spec.event_type, source_key), now):
            record.stats.events_suppressed += 1
            return None
        if record.rate_limiter is not None and not record.rate_limiter.allow(now):
            record.stats.events_dropped += 1
            self._warn(
                record,
                f"more than {self.settings.max_events_per_second} events per second "
                "(plugins.max_events_per_second); the excess is dropped",
            )
            return None
        details = checked.details
        if checked.destination_ip is not None:
            details += f" [to {addresses.format_endpoint(checked.destination_ip, checked.destination_port)}]"
        elif checked.destination_port is not None:
            details += f" [to port {checked.destination_port}]"
        record.stats.events_emitted += 1
        return Event(
            event_type=checked.spec.event_type,
            source_ip=checked.source_ip,
            details=details,
            timestamp=to_datetime(timestamp),
            destination_ip=checked.destination_ip,
            severity=checked.severity,
        )

    def _warn(self, record: PluginRecord, message: str) -> None:
        """A one-line warning about a plugin, at most once per
        WARNING_INTERVAL seconds per plugin."""
        now = self._clock()
        if record.last_warning is None or now - record.last_warning >= WARNING_INTERVAL:
            record.last_warning = now
            logger.warning("Plugin %s: %s", record.name, message)

    def _error(self, record: PluginRecord, message: str, exc: Optional[BaseException] = None) -> None:
        """Counts one plugin error: the traceback at debug level, a
        rate-limited one-line warning, and the circuit breaker."""
        record.stats.errors += 1
        if exc is not None:
            logger.debug("Plugin %s: %s", record.name, message, exc_info=(type(exc), exc, exc.__traceback__))
        self._warn(record, message)
        if record.breaker is not None:
            reason = record.breaker.record(self._clock())
            if reason:
                self.disable(record.name, reason)

    def disable(self, name: str, reason: str) -> bool:
        """Stops an active plugin for the rest of the run (it never receives
        packets again until restart). False if it wasn't active."""
        with self._lock:
            record = self.record(name)
            if record is None or record.status != ACTIVE:
                return False
            record.status, record.reason = DISABLED, reason
            self._active = self.active
        logger.warning("Plugin %s disabled for the rest of this run: %s", name, reason)
        return True

    def teardown(self) -> None:
        """Calls teardown() on every plugin that was set up and saves its
        state. Errors are logged, never raised, so shutdown goes on."""
        for record in self.records:
            if record.plugin is None:
                continue
            try:
                record.plugin.teardown()
            except KeyboardInterrupt:
                raise
            except BaseException as exc:  # noqa: BLE001 - shutdown must go on
                logger.warning("Plugin %s: teardown raised %s", record.name, short_reason(exc))
                logger.debug("Plugin %s teardown traceback", record.name, exc_info=True)
            if record.state is not None:
                try:
                    record.state.save()
                except Exception:  # noqa: BLE001 - shutdown must go on
                    logger.warning("Plugin %s: its state could not be saved", record.name, exc_info=True)

    def status(self) -> List[Dict[str, Any]]:
        """Every configured plugin's summary, for /api/plugins."""
        with self._lock:
            return [record.summary() for record in self.records]


def build_plugin_host(config: Any) -> Optional[PluginHost]:
    """The PluginHost for a capture run, loaded, or None when plugins are
    disabled. Problems in the plugins section are logged; an invalid
    plugins.load entry is skipped, the rest still load."""
    from src.config import validate_plugins

    settings = config.plugins
    entries, problems = validate_plugins(settings)
    for problem in problems:
        logger.error("%s", problem)
    if not settings.enabled:
        return None
    if not entries:
        logger.info("plugins.enabled is on, but plugins.load names no plugins; none are loaded")
    host = PluginHost(
        settings,
        entries,
        aggregate_prefix_length=config.ipv6.aggregate_prefix_length,
        whitelist=config.whitelist,
    )
    host.load()
    return host
