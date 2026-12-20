"""The plugin command-line tools: --list-plugins, --plugins-hash,
--check-plugins and --new-plugin. None of them starts packet capture.
Each returns the process exit code and prints to `out`."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import IO, List, Optional

from src.config import Config, validate_plugins
from src.packet_info import PacketInfo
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


def synthetic_packets() -> List[PacketInfo]:
    """A few made-up packets of different kinds, for --check-plugins: no
    real traffic is involved."""
    base = 1_700_000_000.0
    return [
        PacketInfo(timestamp=base, src_ip="198.51.100.20", dst_ip="192.0.2.10", protocol="TCP",
                   src_port=51000, dst_port=23, tcp_flags="S", length=60, ip_length=40, ip_version=4),
        PacketInfo(timestamp=base + 0.1, src_ip="192.0.2.10", dst_ip="198.51.100.53", protocol="UDP",
                   src_port=53000, dst_port=53, length=80, ip_version=4, dns_qname="example.com", dns_qtype="A"),
        PacketInfo(timestamp=base + 0.2, src_ip="198.51.100.21", dst_ip="192.0.2.10", protocol="ICMP",
                   icmp_type=8, icmp_code=0, length=98, ip_version=4),
        PacketInfo(timestamp=base + 0.3, src_ip="2001:db8::20", dst_ip="2001:db8::10", protocol="TCP",
                   src_port=51001, dst_port=443, tcp_flags="S", length=80, ip_version=6, hop_limit=64),
        PacketInfo(timestamp=base + 0.4, src_mac="02:00:00:00:00:01", is_arp=True, arp_op=1,
                   src_ip="192.0.2.30", dst_ip="192.0.2.1", length=42),
    ]


def check_plugins(config: Config, out: Optional[IO[str]] = None) -> int:
    """--check-plugins: loads every plugin in plugins.load exactly as a
    capture would (all checks, pins, import, info, event types, setup),
    runs selftest(), feeds synthetic packets through process_packet and
    on_tick, and prints PASS or FAIL per plugin with the reasons. 1 if any
    plugin fails (or a plugins.load entry is invalid), 0 otherwise."""
    from src.plugins import registry
    from src.plugins.host import ACTIVE, PluginHost
    from src.plugins.loader import short_reason

    out = out or sys.stdout
    settings = config.plugins
    entries, problems = validate_plugins(settings)
    for problem in problems:
        print(f"config: {problem}", file=out)
    invalid = any("is invalid and skipped" in problem or problem.startswith("plugins.load") for problem in problems)
    if not settings.enabled:
        print("Note: plugins.enabled is false, so these plugins are not loaded during capture.", file=out)
    if not entries:
        print("No plugins are listed in plugins.load.", file=out)
        return 1 if invalid else 0
    registry.clear()
    host = PluginHost(settings, entries, state_root=None)
    host.load()
    failed = invalid
    for record in host.records:
        reasons: List[str] = []
        if record.status != ACTIVE:
            reasons.append(f"{record.status}: {record.reason}")
        else:
            plugin = record.plugin
            try:
                if plugin is not None:
                    plugin.selftest()
            except Exception as exc:  # noqa: BLE001 - report any selftest failure
                reasons.append(f"selftest failed: {short_reason(exc)}")
            errors = record.stats.errors
            for packet in synthetic_packets():
                host.process_packet(packet)
            host.maybe_tick(synthetic_packets()[-1].timestamp)
            if record.stats.errors > errors:
                count = record.stats.errors - errors
                reasons.append(f"{count} error(s) on synthetic packets (details in the log)")
            if record.status != ACTIVE:
                reasons.append(f"disabled: {record.reason}")
        if reasons:
            failed = True
            print(f"[FAIL] {record.name}: " + "; ".join(reasons), file=out)
        else:
            pin = "pinned" if record.pinned else "NOT pinned"
            print(f"[PASS] {record.name} {record.version} (sha256 {record.sha256[:12]}, {pin}, "
                  f"{len(record.specs)} event type(s), {record.stats.events_emitted} synthetic event(s))", file=out)
    host.teardown()
    registry.clear()
    return 1 if failed else 0


def new_plugin(config: Config, name: str, out: Optional[IO[str]] = None) -> int:
    """--new-plugin NAME: writes a plugin skeleton to the plugin directory
    (creating the directory, writable only by its owner, if it's missing)
    and prints the config.yaml lines that enable it. Never overwrites."""
    from src.plugins.naming import validate_name
    from src.plugins.template import render

    out = out or sys.stdout
    try:
        validate_name(name)
    except PluginRefused as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    folder = Path(config.plugins.directory)
    try:
        folder.mkdir(mode=0o755, parents=True, exist_ok=True)
        directory = resolve_directory(folder)
    except (OSError, PluginRefused) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    path = directory / f"{name}.py"
    if os.path.lexists(path) or os.path.lexists(directory / name):
        print(f"Error: {directory.name}/{name}.py or {directory.name}/{name}/ already exists; "
              "not overwriting it", file=sys.stderr)
        return 1
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except OSError as exc:
        print(f"Error: could not create {directory.name}/{name}.py: {exc.strerror}", file=sys.stderr)
        return 1
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(render(name))
    print(f"Created {directory.name}/{name}.py. Edit it, then run: python main.py --check-plugins", file=out)
    print("To enable it, add to config.yaml (pin it with --plugins-hash once it's done):", file=out)
    print(f"plugins:\n  enabled: true\n  load:\n    - name: {name}\n      config:\n        ports: [23]", file=out)
    return 0
