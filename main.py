#!/usr/bin/env python3
"""Entry point for NetSentry, run this to start it up.

Some examples (from the project root):

    List available interfaces:
        python main.py --list-interfaces

    Capture on eth0 with all detectors + the web dashboard on:
        sudo python main.py -i eth0 --web

    Capture on multiple interfaces at once (e.g. wired + wireless):
        sudo python main.py -i eth0 wlan0 --web

    Only care about port scans and SYN floods:
        sudo python main.py -i eth0 --detectors port_scan,dos

    Just want to browse events already in the db, no live capture:
        python main.py --web-only

    PDF report of yesterday's events, or of a custom range (no capture,
    just reads the database):
        python main.py --report daily
        python main.py --report custom --from 2026-11-01 --to 2026-11-07

    Dashboard accounts (with auth.enabled in config.yaml; passwords are
    always prompted for, never passed on the command line):
        python main.py --create-user alice --role admin
        python main.py --list-users

Note you'll need root/admin rights for real packet capture (scapy needs it).
"""

from __future__ import annotations

import argparse
import logging
import sys
import threading
from datetime import date, datetime, timedelta
from getpass import getpass
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.assets import cli as assets_cli
from src.assets.service import build_asset_service
from src.auto_block import AutoBlocker
from src.config import Config, check_assets_config, check_incidents_config, check_ipv6_config, load_config
from src.database import Database
from src.engine import DETECTOR_NAMES, DetectionEngine, build_detectors
from src.geoip import GeoIPLookup
from src.incidents import cli as incidents_cli
from src.incidents.service import build_incident_service
from src.logging_config import setup_logging
from src.notifications import NotificationDispatcher
from src.pcap_export import PcapExporter
from src.reports.scheduler import ReportScheduler
from src.siem.dispatcher import SiemForwarder
from src.sniffer import NetworkSniffer, default_bpf_filter, list_interfaces
from src.threat_intel import ThreatIntelLookup

logger = logging.getLogger("netsentry.main")


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    """Parses the CLI args (defaults to sys.argv[1:] if you don't pass anything)."""
    parser = argparse.ArgumentParser(
        prog="netsentry",
        description="NetSentry: a lightweight Python network intrusion detection system.",
    )
    parser.add_argument(
        "-i", "--interface",
        nargs="+",
        metavar="IFACE",
        help=(
            "Network interface(s) to capture on (see --list-interfaces). "
            "Accepts more than one to capture on several at once, e.g. "
            "'-i eth0 wlan0'. Overrides config.yaml's 'interfaces' when given."
        ),
        default=None,
    )
    parser.add_argument(
        "-c", "--config",
        help="Path to a YAML configuration file (default: config.yaml).",
        default="config.yaml",
    )
    parser.add_argument(
        "--detectors",
        help=(
            "Comma-separated list of detectors to enable, overriding config.yaml. "
            f"Choices: {', '.join(DETECTOR_NAMES)}."
        ),
        default=None,
    )
    parser.add_argument(
        "--bpf-filter",
        help=(
            "Berkeley Packet Filter expression to restrict capture (default: 'ip or ip6 or arp', "
            "or 'ip or arp' with ipv6.enabled: false in config.yaml)."
        ),
        default=None,
    )
    parser.add_argument(
        "--web",
        action="store_true",
        help="Also start the Flask web dashboard alongside packet capture.",
    )
    parser.add_argument(
        "--web-only",
        action="store_true",
        help="Only run the web dashboard (no packet capture); browse an existing database.",
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="List available network interfaces and exit.",
    )
    auto_block_group = parser.add_mutually_exclusive_group()
    auto_block_group.add_argument(
        "--auto-block-dry-run",
        action="store_true",
        help="Force auto_block into dry-run mode (log only, never touch the firewall), overriding config.yaml.",
    )
    auto_block_group.add_argument(
        "--auto-block-live",
        action="store_true",
        help=(
            "Force auto_block into live mode (actually apply firewall rules), overriding "
            "config.yaml. Only use this once you're sure -- see README.md 'Automatic Blocking'."
        ),
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print the NetSentry version and exit.",
    )
    parser.add_argument(
        "--notify-test",
        action="store_true",
        help=(
            "Send one test notification to every enabled notification channel (Discord, "
            "Telegram, email, Slack, Teams), print the result for each, and exit (no capture)."
        ),
    )
    parser.add_argument(
        "--siem-test",
        action="store_true",
        help=(
            "Send one synthetic test event (type 'siem_test') to every SIEM destination in "
            "config.yaml, print the result for each, and exit (no packet capture)."
        ),
    )
    plugins_group = parser.add_argument_group(
        "plugins",
        "Custom detector plugins (plugins in config.yaml, docs/plugins.md). These exit without "
        "starting packet capture.",
    )
    plugins_group.add_argument(
        "--list-plugins",
        action="store_true",
        help="List the configured plugins and their checks, and the files in the plugin directory "
        "that aren't enabled (never imported).",
    )
    plugins_group.add_argument(
        "--plugins-hash",
        metavar="NAME",
        help="Print the SHA-256 pin of plugin NAME in the plugin directory, ready for config.yaml.",
    )
    plugins_group.add_argument(
        "--check-plugins",
        action="store_true",
        help="Load every plugin in plugins.load as a capture would, run its selftest and some synthetic "
        "packets through it, and print PASS or FAIL for each (exit code 1 if any fail).",
    )
    plugins_group.add_argument(
        "--new-plugin",
        metavar="NAME",
        help="Create a plugin skeleton NAME.py in the plugin directory (never overwrites) and print "
        "the config.yaml lines that enable it.",
    )
    report_group = parser.add_argument_group(
        "reports", "Write a PDF summary report from the database and exit (no packet capture)."
    )
    report_group.add_argument(
        "--report",
        choices=("daily", "weekly", "custom"),
        help=(
            "daily: yesterday; weekly: the last 7 whole days; custom: --from/--to. "
            "Written to reports.output_dir unless --report-output is given."
        ),
    )
    report_group.add_argument(
        "--from",
        dest="report_from",
        metavar="ISO_DATE",
        help="Start of a custom report, e.g. 2026-11-01 or 2026-11-01T08:00 (local time).",
    )
    report_group.add_argument(
        "--to",
        dest="report_to",
        metavar="ISO_DATE",
        help=(
            "End of a custom report (default: now). A date alone includes that whole day, "
            "so --from 2026-11-01 --to 2026-11-07 covers seven days."
        ),
    )
    report_group.add_argument(
        "--report-output",
        metavar="PATH",
        help="Write the report to this file instead of reports.output_dir.",
    )
    users_group = parser.add_argument_group(
        "dashboard users",
        "Manage dashboard accounts (see README.md 'Dashboard Authentication') and exit. "
        "Only needs the database, never starts packet capture. Passwords are always "
        "prompted for, hidden -- never pass one as an argument.",
    )
    user_commands = users_group.add_mutually_exclusive_group()
    user_commands.add_argument(
        "--create-user", metavar="USERNAME", help="Create an account (needs --role)."
    )
    users_group.add_argument(
        "--role", choices=("admin", "viewer"), help="Role for --create-user: admin or viewer."
    )
    user_commands.add_argument(
        "--set-password", metavar="USERNAME", help="Set a new password for an account."
    )
    user_commands.add_argument("--list-users", action="store_true", help="List all accounts.")
    user_commands.add_argument("--delete-user", metavar="USERNAME", help="Delete an account.")
    user_commands.add_argument(
        "--set-role", nargs=2, metavar=("USERNAME", "ROLE"), help="Change an account's role."
    )
    user_commands.add_argument("--disable-user", metavar="USERNAME", help="Disable an account.")
    user_commands.add_argument("--enable-user", metavar="USERNAME", help="Re-enable an account.")
    blocks_group = parser.add_argument_group(
        "blocked IPs",
        "Block and unblock IPs by hand and exit, with the same safety rules and audit log as "
        "the dashboard (see README.md 'Managing Blocked IPs'). Never starts packet capture. "
        "Follows auto_block.dry_run (or --auto-block-live / --auto-block-dry-run); with "
        "dry run off, run it with the privileges the firewall commands need (root/Administrator).",
    )
    block_commands = blocks_group.add_mutually_exclusive_group()
    block_commands.add_argument("--block", metavar="IP", help="Block an IP address or CIDR range.")
    blocks_group.add_argument(
        "--duration", type=int, metavar="MINUTES",
        help="How long --block lasts, in minutes (0 = permanent; default: block_management.default_duration_minutes).",
    )
    blocks_group.add_argument(
        "--reason", metavar="TEXT", help="Why --block was used (shown in the dashboard and audit log)."
    )
    block_commands.add_argument("--unblock", metavar="IP", help="Lift the block on an IP address or CIDR range.")
    block_commands.add_argument("--list-blocks", action="store_true", help="List the active blocks.")
    block_commands.add_argument(
        "--audit-log", action="store_true", help="Show the block management audit log, newest first."
    )
    blocks_group.add_argument(
        "--limit", type=int, metavar="N",
        help="How many --audit-log entries, --list-incidents or --list-devices rows to show (default 50).",
    )
    incidents_cli.add_arguments(parser)
    assets_cli.add_arguments(parser)
    return parser.parse_args(argv)


def _wants_user_command(args: argparse.Namespace) -> bool:
    return bool(
        args.create_user or args.set_password or args.list_users or args.delete_user
        or args.set_role or args.disable_user or args.enable_user
    )


def _prompt_new_password(username: str) -> Optional[str]:
    """Asks for a new password twice, without echoing it. None if the two
    entries differ or the prompt was aborted."""
    try:
        password = getpass(f"New password for {username}: ")
        confirm = getpass("Repeat the password: ")
    except (EOFError, KeyboardInterrupt):
        print("\nAborted.", file=sys.stderr)
        return None
    if password != confirm:
        print("Error: the passwords don't match.", file=sys.stderr)
        return None
    return password


def run_user_command(args: argparse.Namespace, config: Config, database: Database) -> int:
    """Handles the dashboard account flags (--create-user, --list-users,
    ...): applies the same rules as the user management page, prints the
    result and returns the exit code. Never starts packet capture."""
    from src import auth

    min_length = config.auth.min_password_length
    if args.role and not args.create_user:
        print("Error: --role only applies to --create-user.", file=sys.stderr)
        return 1
    try:
        if args.create_user:
            if not args.role:
                print("Error: --create-user needs --role admin or --role viewer.", file=sys.stderr)
                return 1
            username = auth.validate_username(args.create_user)
            if database.get_user_by_username(username) is not None:
                raise auth.AccountError(f"A user named {username!r} already exists.")
            password = _prompt_new_password(username)
            if password is None:
                return 1
            user = auth.create_account(database, username, password, args.role, min_length)
            logger.info("CLI: created dashboard user %r (%s)", user.username, user.role)
            print(f"Created {user.role} user {user.username!r}.")
            if not config.auth.enabled:
                print("Note: auth.enabled is false in the config, so the dashboard doesn't ask for a login yet.")
        elif args.set_password:
            account = database.get_user_by_username(args.set_password)
            if account is None:
                raise auth.AccountError(f"No user named {args.set_password!r}.")
            password = _prompt_new_password(account.username)
            if password is None:
                return 1
            auth.set_account_password(database, account.username, password, min_length)
            logger.info("CLI: set a new password for dashboard user %r", account.username)
            print(f"Password for {account.username!r} updated.")
        elif args.list_users:
            users = database.list_users()
            if not users:
                print("No dashboard users yet. Create one with --create-user NAME --role admin.")
            for user in users:
                last = user.last_login_at.strftime("%Y-%m-%d %H:%M UTC") if user.last_login_at else "never"
                status = "disabled" if user.disabled else "enabled"
                print(f"{user.username:<32} {user.role:<7} {status:<9} last sign-in: {last}")
        elif args.delete_user:
            auth.delete_account(database, args.delete_user)
            logger.info("CLI: deleted dashboard user %r", args.delete_user)
            print(f"Deleted {args.delete_user!r}.")
        elif args.set_role:
            username, role = args.set_role
            user = auth.set_account_role(database, username, role)
            logger.info("CLI: set the role of dashboard user %r to %s", user.username, role)
            print(f"{user.username!r} is now {user.role}.")
        else:
            disabled = bool(args.disable_user)
            user = auth.set_account_disabled(database, args.disable_user or args.enable_user, disabled)
            verb = "Disabled" if disabled else "Enabled"
            logger.info("CLI: %s dashboard user %r", verb.lower(), user.username)
            print(f"{verb} {user.username!r}.")
    except auth.AccountError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


def _wants_block_command(args: argparse.Namespace) -> bool:
    return bool(
        args.block or args.unblock or args.list_blocks or args.audit_log
        or args.duration is not None or args.reason is not None or args.limit is not None
    )


def run_block_command(args: argparse.Namespace, config: Config, database: Database) -> int:
    """Handles --block, --unblock, --list-blocks and --audit-log: the same
    BlockManager, safety rules and audit log as the dashboard, with "cli"
    as the actor. Prints the result and returns the exit code. Never
    starts packet capture."""
    from src.block_management import ACTOR_CLI, BlockFailed, BlockManager, BlockRefused

    if (args.duration is not None or args.reason is not None) and not args.block:
        print("Error: --duration and --reason only apply to --block.", file=sys.stderr)
        return 1
    if args.limit is not None and not args.audit_log:
        print("Error: --limit only applies to --audit-log, --list-incidents and --list-devices.", file=sys.stderr)
        return 1
    if not (args.block or args.unblock or args.list_blocks or args.audit_log):
        return 1

    manager = BlockManager(config, database)
    try:
        if args.block:
            result = manager.block(args.block, args.duration, args.reason or "", actor=ACTOR_CLI)
            print(result.message)
        elif args.unblock:
            print(manager.unblock_target(args.unblock, actor=ACTOR_CLI).message)
        elif args.list_blocks:
            blocks = database.get_blocked_ips()
            if not blocks:
                print("No IPs are currently blocked.")
            for block in blocks:
                expires = block.expires_at.strftime("%Y-%m-%d %H:%M UTC") if block.expires_at else "permanent"
                flag = " (dry run, not applied)" if block.dry_run else ""
                origin = block.created_by if block.source == "manual" else block.event_type
                reason = f"  reason: {block.reason}" if block.reason else ""
                print(f"{block.source_ip:<20} {block.source + flag:<30} expires: {expires:<20} by: {origin}{reason}")
        else:
            limit = args.limit if args.limit is not None else 50
            if limit < 1:
                print("Error: --limit must be at least 1.", file=sys.stderr)
                return 1
            entries = database.get_audit_entries(limit=limit)
            if not entries:
                print("The audit log is empty.")
            for entry in entries:
                when = entry.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
                print(
                    f"{when}  {entry.actor:<12} {entry.action:<16} {entry.target:<20} "
                    f"{entry.result:<8} {entry.details}"
                )
    except BlockRefused as exc:
        print(f"Refused ({exc.rule}): {exc}", file=sys.stderr)
        return 1
    except BlockFailed as exc:
        print(f"Error: {exc}", file=sys.stderr)
        if not manager.dry_run:
            print("Live firewall changes need root (Linux) or an Administrator terminal (Windows).", file=sys.stderr)
        return 1
    if (args.block or args.unblock) and manager.dry_run:
        print("Note: auto_block.dry_run is on, so the firewall was not touched (use --auto-block-live to apply).")
    return 0


def _parse_report_time(value: str, end: bool) -> datetime:
    """An ISO date or datetime from --from/--to, as local time. A bare
    date means the start of that day -- or, for --to, the end of it."""
    moment = datetime.fromisoformat(value)
    try:
        date.fromisoformat(value)
    except ValueError:
        return moment  # had a time part
    return moment + timedelta(days=1) if end else moment


def run_report(args: argparse.Namespace, config: Config, database: Database) -> int:
    """Handles --report: writes the PDF, prints its path, returns the exit
    code. Never starts packet capture."""
    from src.reports import custom_period, daily_period, weekly_period, write_report

    if args.report != "custom" and (args.report_from or args.report_to):
        print("Error: --from/--to only apply to --report custom.", file=sys.stderr)
        return 1
    today = date.today()
    try:
        if args.report == "daily":
            period = daily_period(today - timedelta(days=1))
        elif args.report == "weekly":
            period = weekly_period(today - timedelta(days=7))
        else:
            if not args.report_from:
                print("Error: --report custom needs --from (and optionally --to).", file=sys.stderr)
                return 1
            start = _parse_report_time(args.report_from, end=False)
            end = _parse_report_time(args.report_to, end=True) if args.report_to else datetime.now()
            period = custom_period(start, end)
    except ValueError as exc:
        print(f"Error: invalid report range: {exc}", file=sys.stderr)
        return 1

    try:
        path = write_report(database, period, args.report_output, settings=config.reports)
    except Exception as exc:  # noqa: BLE001 - report the failure, don't dump a traceback
        logger.exception("Failed to generate report")
        print(f"Error: could not generate the report: {exc}", file=sys.stderr)
        return 1
    print(f"Report written to {path}")
    return 0


def run_notify_test(config: Config) -> int:
    """--notify-test: sends "NetSentry test notification, no action needed"
    to every enabled channel and prints how each one went, without ever
    printing a webhook URL or token. 0 if every channel took it, 1
    otherwise."""
    dispatcher = NotificationDispatcher(config, background=False)
    results = dispatcher.send_test()
    if not results:
        print("No notification channels are enabled (notifications in config.yaml).")
        return 1
    print(f"Sending a test notification (no action needed) to {len(results)} channel(s):")
    for channel, delivered, outcome in results:
        print(f"  [{'OK' if delivered else 'FAILED'}] {channel}: {outcome}")
    return 0 if all(delivered for _, delivered, _ in results) else 1


def run_siem_test(config: Config) -> int:
    """--siem-test: sends the synthetic siem_test event to every configured
    destination in its own format and prints how each one went. 0 if every
    destination took it, 1 otherwise."""
    import copy

    # enabled off: no sender threads are set up, send_test() connects directly
    test_config = copy.deepcopy(config)
    test_config.siem.enabled = False
    forwarder = SiemForwarder(test_config, start=False)
    results = forwarder.send_test()
    if not results:
        print("No SIEM destinations are configured (siem.destinations in config.yaml).")
        return 1

    print(f"Sending a synthetic 'siem_test' event (not a real detection) to {len(results)} destination(s):")
    for result in results:
        if result.format:
            label = f"{result.name} ({result.format} over {result.transport} to {result.target})"
        else:
            label = result.name
        print(f"  [{'OK' if result.delivered else 'FAILED'}] {label}: {result.outcome}")
    if not config.siem.enabled:
        print("Note: siem.enabled is false, so events are not forwarded during capture yet.")
    return 0 if all(result.delivered for result in results) else 1


def _is_loopback_host(host: str) -> bool:
    """True if binding the dashboard to host only exposes it to this
    machine (127.0.0.1, ::1, localhost) -- not 0.0.0.0, a LAN address etc.
    The same check the dashboard uses for its block management rules."""
    from src.web import is_loopback_host

    return is_loopback_host(host)


def dashboard_security_warnings(config: Config) -> List[str]:
    """Startup warnings about how the dashboard is exposed -- each one is
    logged by run_web_dashboard(). Nothing to warn about while it only
    listens on the local machine."""
    if _is_loopback_host(config.web.host):
        return []
    where = f"{config.web.host}:{config.web.port}"
    if not config.auth.enabled:
        if config.web.username and config.web.password:
            protection = "only the legacy shared Basic Auth login"
        else:
            protection = "NO authentication"
        return [
            f"The dashboard listens on {where} (beyond this machine) with {protection}: "
            "anyone who can reach it can read the captured events. Set auth.enabled: true "
            "in config.yaml and create an admin with --create-user (see README.md "
            "'Dashboard Authentication')."
        ]
    if not config.web.https:
        return [
            f"Dashboard authentication is on but the dashboard listens on {where} over plain "
            "HTTP: passwords and session cookies travel unencrypted. Set web.https: true."
        ]
    return []


def _siem_not_running(config: Config) -> Dict[str, Any]:
    """The dashboard's SIEM status when nothing is forwarding (--web-only,
    or siem.enabled off)."""
    return {"enabled": bool(config.siem.enabled), "running": False, "destinations": []}


# dashboards started on a background thread by run_web_dashboard, so
# main() can end their live streams before it closes the database
_background_dashboards: List[Any] = []


def stop_live_stream(app: Any) -> None:
    """Ends every open live event stream of a dashboard app and stops its
    poller thread (see src/live_stream/hub.py) -- on shutdown."""
    hub = app.config.get("NETSENTRY_LIVE_STREAM")
    if hub is not None:
        hub.shutdown()


def stop_background_dashboards() -> None:
    """stop_live_stream() for every dashboard run_web_dashboard started in
    the background."""
    while _background_dashboards:
        stop_live_stream(_background_dashboards.pop())


def run_web_dashboard(
    database: Database,
    config: Config,
    blocking: bool,
    siem: Optional[SiemForwarder] = None,
    plugin_host: Optional[Any] = None,
) -> Optional[threading.Thread]:
    """Starts the Flask dashboard. siem, when capture is forwarding events,
    feeds the dashboard's SIEM status; plugin_host, when capture runs
    plugins, its Plugins panel.

    blocking=True runs it in the current thread and never comes back (until
    you Ctrl+C it). blocking=False spins it up on a daemon thread instead and
    returns right away, which is what we want when the sniffer also needs the
    main thread.

    The server always runs threaded (one thread per connection): each open
    live event stream (/api/stream) holds a connection for as long as its
    dashboard tab is open, and a single-threaded server would let one of
    them block every other request.
    """
    from src.block_management import BlockManager
    from src.web import create_app

    for warning in dashboard_security_warnings(config):
        logger.warning(warning)

    app = create_app(
        database,
        refresh_interval=config.web.refresh_interval,
        username=config.web.username,
        password=config.web.password,
        reports_config=config.reports,
        auth_config=config.auth,
        tls=config.web.https,
        block_manager=BlockManager(config, database),
        bind_host=config.web.host,
        siem_status=siem.status if siem is not None else lambda: _siem_not_running(config),
        live_stream_config=config.live_stream,
        incidents_config=config.incidents,
        assets_config=config.assets,
        plugin_host=plugin_host,
    )

    ssl_context = None
    scheme = "http"
    if config.web.https:
        from src.web import ensure_self_signed_cert

        cert_file, key_file = ensure_self_signed_cert(config.web.cert_file, config.web.key_file)
        ssl_context = (str(cert_file), str(key_file))
        scheme = "https"

    def _run() -> None:
        app.run(
            host=config.web.host,
            port=config.web.port,
            debug=False,
            use_reloader=False,
            ssl_context=ssl_context,
            threaded=True,
        )

    url = f"{scheme}://{config.web.host}:{config.web.port}"
    if blocking:
        logger.info("Starting web dashboard at %s", url)
        try:
            _run()
        finally:
            stop_live_stream(app)
        return None

    _background_dashboards.append(app)
    thread = threading.Thread(target=_run, name="netsentry-web", daemon=True)
    thread.start()
    logger.info("Web dashboard running at %s", url)
    return thread


def main(argv: Optional[List[str]] = None) -> int:
    """Actual entry point. Parses args, loads config, wires everything
    together and kicks off capture (or just the dashboard if --web-only).
    Returns 0 on success, something else if it blew up.
    """
    args = parse_args(argv)

    if args.version:
        from src import __version__
        print(f"NetSentry {__version__} - by Deipedra")
        return 0

    if args.list_interfaces:
        try:
            interfaces = list_interfaces()
        except RuntimeError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        if not interfaces:
            print("No network interfaces were found.")
        else:
            print("Available network interfaces:")
            for name in interfaces:
                print(f"  - {name}")
        return 0

    try:
        config: Config = load_config(args.config)
    except ValueError as exc:
        print(f"Error: invalid configuration file: {exc}", file=sys.stderr)
        return 1

    if args.auto_block_dry_run:
        config.auto_block.dry_run = True
    elif args.auto_block_live:
        config.auto_block.dry_run = False

    setup_logging(level=config.logging.level, log_file=config.logging.file)

    if args.siem_test:
        return run_siem_test(config)

    if args.list_plugins:
        from src.plugins import cli as plugin_cli

        return plugin_cli.list_plugins(config)

    if args.plugins_hash:
        from src.plugins import cli as plugin_cli

        return plugin_cli.plugins_hash(config, args.plugins_hash)

    if args.check_plugins:
        from src.plugins import cli as plugin_cli

        return plugin_cli.check_plugins(config)

    if args.new_plugin:
        from src.plugins import cli as plugin_cli

        return plugin_cli.new_plugin(config, args.new_plugin)

    if args.notify_test:
        return run_notify_test(config)

    if args.update_oui:
        from src.assets.oui_update import run as update_oui

        check_assets_config(config)
        return update_oui(config.assets.oui_paths)

    logger.info("NetSentry starting up")
    for warning in check_ipv6_config(config) + check_incidents_config(config) + check_assets_config(config):
        logger.warning(warning)

    if config.auto_block.enabled:
        if config.auto_block.dry_run:
            logger.info("Auto-block is enabled in DRY-RUN mode -- no firewall rules will be applied.")
        else:
            logger.warning(
                "Auto-block is enabled in LIVE mode -- firewall rules WILL be applied to block source IPs."
            )

    # sqlite won't create missing folders itself -- e.g. data/ on a fresh,
    # empty Docker bind mount (logs/ and captures/ already handle this in
    # setup_logging / PcapExporter)
    Path(config.database.path).parent.mkdir(parents=True, exist_ok=True)
    database = Database(config.database.path)

    from src.block_management import prune_block_records

    prune_block_records(database, config.block_management.audit_keep_days)

    if args.report:
        try:
            return run_report(args, config, database)
        finally:
            database.close()

    if _wants_user_command(args) or args.role:
        try:
            return run_user_command(args, config, database)
        finally:
            database.close()

    # before the block commands, which share --limit
    if incidents_cli.wants_command(args):
        try:
            return incidents_cli.run_command(args, config, database)
        finally:
            database.close()

    if assets_cli.wants_command(args):
        try:
            return assets_cli.run_command(args, config, database)
        finally:
            database.close()

    if _wants_block_command(args):
        try:
            return run_block_command(args, config, database)
        finally:
            database.close()

    if args.web_only:
        run_web_dashboard(database, config, blocking=True)
        return 0

    detector_names = args.detectors.split(",") if args.detectors else None
    detector_names = [name.strip() for name in detector_names] if detector_names else None
    try:
        detectors = build_detectors(config, enabled=detector_names)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if not detectors:
        print("Error: no detectors are enabled; nothing to do.", file=sys.stderr)
        return 1

    logger.info("Active detectors: %s", ", ".join(d.name for d in detectors))
    geoip = GeoIPLookup(config, database)
    # Slack/Teams deliver on their own threads; closed (and flushed) below
    notifier = NotificationDispatcher(config, database=database, geoip=geoip)
    pcap_exporter = PcapExporter(config)
    auto_blocker = AutoBlocker(config, database, whitelist=config.whitelist)
    threat_intel = ThreatIntelLookup(config, database, whitelist=config.whitelist)
    report_scheduler = ReportScheduler(config, database)
    # starts one sender thread per destination; closed (and flushed) below
    siem = SiemForwarder(config, geoip=geoip) if config.siem.enabled else None
    if report_scheduler.enabled:
        logger.info(
            "Scheduled reports: %s, written to %s",
            report_scheduler.describe(),
            config.reports.output_dir,
        )
    plugin_host = None
    if config.plugins.enabled:
        # imported only when plugins are on: with them off, nothing in
        # src/plugins/ is loaded at all
        from src.plugins.host import build_plugin_host

        plugin_host = build_plugin_host(config)
    incidents = build_incident_service(database, config, notifier=notifier, siem=siem)
    assets = build_asset_service(database, config)
    engine = DetectionEngine(
        database,
        detectors,
        whitelist=config.whitelist,
        notifier=notifier,
        pcap_exporter=pcap_exporter,
        auto_blocker=auto_blocker,
        threat_intel=threat_intel,
        geoip=geoip,
        report_scheduler=report_scheduler,
        siem=siem,
        plugin_host=plugin_host,
        incidents=incidents,
        assets=assets,
    )

    if args.web:
        run_web_dashboard(database, config, blocking=False, siem=siem, plugin_host=plugin_host)

    interfaces = args.interface if args.interface else config.interfaces
    sniffer = NetworkSniffer(
        interface=interfaces,
        packet_handler=engine.handle_packet,
        bpf_filter=args.bpf_filter or default_bpf_filter(config.ipv6.enabled),
    )

    try:
        sniffer.start()
    except PermissionError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        logger.error("Permission error starting capture: %s", exc)
        return 1
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        logger.error("Failed to start capture: %s", exc)
        return 1
    except KeyboardInterrupt:
        logger.info("Capture stopped by user (Ctrl+C)")
        print("\nStopping NetSentry...")
        return 0
    finally:
        logger.info(
            "Session summary: %d packets processed, %d events raised",
            engine.packet_count,
            engine.event_count,
        )
        if plugin_host is not None:
            # never raises: one plugin's teardown can't stop the shutdown
            plugin_host.teardown()
        if incidents is not None:
            # frees the lease, so a restart correlates right away
            incidents.close()
        if assets is not None:
            # writes what the last flush interval saw
            assets.close()
        if siem is not None:
            siem.close()
        notifier.close()
        # open live streams read the database: end them first
        stop_background_dashboards()
        database.close()

    return 0


if __name__ == "__main__":
    sys.exit(main())
