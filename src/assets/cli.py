"""The device commands of main.py (README.md 'Device Discovery'). None of
them starts packet capture."""

from __future__ import annotations

import argparse
import sys
import time
from typing import List

from src.assets import admin, store
from src.assets.export import write_csv
from src.assets.mac import normalize_mac
from src.assets.models import APPROVED, STATES, Asset, iso
from src.assets.store import AssetFilter
from src.config import Config
from src.database import Database
from src.siem.sanitize import clean_text

DEFAULT_LIMIT = 50


def add_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group(
        "devices",
        "Look at and manage the device inventory and exit (see README.md 'Device Discovery'). Never starts packet "
        "capture.",
    )
    commands = group.add_mutually_exclusive_group()
    commands.add_argument("--list-devices", action="store_true", help="List devices, last seen first.")
    commands.add_argument("--show-device", metavar="MAC", help="Show everything known about a device.")
    commands.add_argument(
        "--approve-device", metavar="MAC", help="Approve a device, on every segment it was seen on.",
    )
    commands.add_argument(
        "--approve-all-devices", action="store_true", help="Approve every unknown device. Look at the list first.",
    )
    commands.add_argument(
        "--export-devices", metavar="PATH", help="Write every device to a new CSV file; an existing one is kept.",
    )
    commands.add_argument(
        "--update-oui", action="store_true",
        help="Download the IEEE vendor registry to assets.oui_paths. The only command here that uses the network.",
    )
    group.add_argument("--state", choices=STATES, help="Only --list-devices in this state.")


def wants_command(args: argparse.Namespace) -> bool:
    return bool(
        args.list_devices or args.show_device or args.approve_device or args.approve_all_devices
        or args.export_devices or args.state
    )


def _error(message: str) -> int:
    print(f"Error: {message}", file=sys.stderr)
    return 1


def _time(seconds: float) -> str:
    return iso(seconds)[:19].replace("T", " ") + " UTC"


def _vendor(asset: Asset) -> str:
    return "private address" if asset.randomized else clean_text(asset.vendor or "unknown vendor", 40)


def _list(args: argparse.Namespace, config: Config, database: Database) -> int:
    limit = args.limit if args.limit is not None else DEFAULT_LIMIT
    if limit < 1:
        return _error("--limit must be at least 1.")
    online_since = time.time() - config.assets.online_threshold_minutes * 60
    with database.transaction() as conn:
        assets, total = store.list_assets(conn, AssetFilter(state=args.state), online_since, limit)
    if not assets:
        print("No devices.")
    for asset in assets:
        addresses = asset.recent_addresses()
        print(
            f"{asset.mac}  {asset.segment:<10} {asset.state:<8} "
            f"{'online ' if asset.last_seen >= online_since else 'offline'} {_time(asset.last_seen)}  "
            f"{addresses[0].ip if addresses else '-':<16} {_vendor(asset)}"
            + (f"  {clean_text(asset.label, 100)}" if asset.label else "")
        )
    if total > len(assets):
        print(f"{total - len(assets)} more; use --limit to see them.")
    return 0


def _find(mac_text: str, database: Database) -> List[Asset]:
    """The device on every segment it was seen on, latest first."""
    mac = normalize_mac(mac_text)
    if mac is None:
        raise ValueError("that is not a MAC address, such as 00:11:22:33:44:55.")
    with database.transaction() as conn:
        found = [asset for _, asset in reversed(store.find_devices(conn, "mac", [mac]))]
        if not found:
            raise ValueError(f"there is no device {mac} in the inventory.")
        return store.fill_details(conn, found)


def _show(asset: Asset, database: Database) -> None:
    print(f"Device {asset.mac} on {asset.segment}")
    print(f"  Vendor:    {_vendor(asset)}")
    print(f"  State:     {asset.state}" + (f", by {clean_text(asset.approved_by, 64)}" if asset.approved_by else ""))
    print(f"  Seen:      {_time(asset.first_seen)} to {_time(asset.last_seen)}" + (" (stale)" if asset.stale else ""))
    for name, value in (
        ("Label", clean_text(asset.label, 100)), ("Hostname", clean_text(asset.hostname or "", 64)),
        ("DHCP class", clean_text(asset.vendor_class or "", 64)), ("Roles", ", ".join(asset.roles)),
        ("OS hint", f"{asset.os_hint} ({asset.os_confidence} confidence, a guess)" if asset.os_hint else ""),
        ("Signature", asset.os_signature or ""),
    ):
        if value:
            print(f"  {name + ':':<10} {value}")
    for address in asset.recent_addresses():
        print(f"  Address:   {address.ip}, from {address.source}, last seen {_time(address.last_seen)}"
              + (", also used by another device" if address.conflict else ""))
    for (protocol, port), service in sorted(asset.services.items()):
        print(f"  Service:   {protocol}/{port}, {service.count} connection(s), last {_time(service.last_seen)}")
    for line in asset.note.splitlines():
        print(f"  Note:      {clean_text(line, 1000)}")
    with database.transaction() as conn:
        for entry in store.audit_for(conn, admin.target(asset)):
            when = _time(entry.timestamp.timestamp())
            print(f"  Audit:     {when}  {entry.actor}  {entry.action}  {clean_text(entry.details, 200)}")


def _export(path: str, database: Database) -> int:
    with database.transaction() as conn:
        assets = store.load_assets(conn)
    try:
        # "x": never overwrites, also if the file appears right now
        with open(path, "x", encoding="utf-8", newline="") as output:
            write_csv(assets, output)
    except FileExistsError:
        return _error(f"{path} already exists; choose another name.")
    except OSError as exc:
        return _error(f"could not write {path}: {exc.strerror or exc}.")
    print(f"{len(assets)} device(s) written to {path}.")
    return 0


def run_command(args: argparse.Namespace, config: Config, database: Database) -> int:
    """Runs the requested command, prints its result and returns the exit
    code: 0 when it worked, 1 when it didn't."""
    if args.state and not args.list_devices:
        return _error("--state only applies to --list-devices.")
    if args.limit is not None and not args.list_devices:
        return _error("--limit doesn't apply to this command.")
    try:
        if args.show_device:
            for asset in _find(args.show_device, database):
                _show(asset, database)
            return 0
        if args.approve_device:
            for asset in _find(args.approve_device, database):
                assert asset.id is not None  # nosec B101 - it has a row
                admin.set_state(database, asset.id, APPROVED, admin.ACTOR_CLI)
                print(f"{admin.target(asset)} is approved.")
            return 0
    except ValueError as exc:
        return _error(str(exc))
    if args.export_devices:
        return _export(args.export_devices, database)
    if args.approve_all_devices:
        print(f"{admin.approve_all(database, admin.ACTOR_CLI)} device(s) approved.")
        return 0
    return _list(args, config, database)
