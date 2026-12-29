"""The incident commands of main.py: --list-incidents, --show-incident,
--rebuild-incidents and --set-incident-status. None of them starts packet
capture."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone

from src.config import Config
from src.database import Database
from src.incidents.models import SYSTEM_STATUSES, Incident
from src.incidents.scoring import SEVERITIES
from src.incidents.store import MAX_PAGE_SIZE, IncidentFilter, IncidentStore

DEFAULT_LIMIT = 50


def add_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group(
        "incidents",
        "Look at and manage incidents and exit (see README.md 'Incident Correlation'). Never starts packet capture.",
    )
    commands = group.add_mutually_exclusive_group()
    commands.add_argument("--list-incidents", action="store_true", help="List incidents, most recent first.")
    group.add_argument("--status", choices=SYSTEM_STATUSES, help="Only --list-incidents with this status.")
    group.add_argument("--severity", choices=SEVERITIES, help="Only --list-incidents with this severity.")


def wants_command(args: argparse.Namespace) -> bool:
    return bool(args.list_incidents or args.status or args.severity)


def _error(message: str) -> int:
    print(f"Error: {message}", file=sys.stderr)
    return 1


def _time(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _line(incident: Incident) -> str:
    return (
        f"#{incident.id:<6} {_time(incident.last_seen)}  {incident.severity:<8} {incident.score.total:>3}  "
        f"{incident.status:<6} {incident.analyst_status:<14} {incident.event_count:>6} events  {incident.title}"
    )


def _list(args: argparse.Namespace, database: Database) -> int:
    limit = args.limit if args.limit is not None else DEFAULT_LIMIT
    if not 1 <= limit <= MAX_PAGE_SIZE:
        return _error(f"--limit must be from 1 to {MAX_PAGE_SIZE}.")
    items, total = IncidentStore(database).list(
        IncidentFilter(status=args.status, severity=args.severity), limit=limit
    )
    if not items:
        print("No incidents.")
    for incident in items:
        print(_line(incident))
    if total > len(items):
        print(f"{total - len(items)} more; use --limit to see them.")
    return 0


def run_command(args: argparse.Namespace, config: Config, database: Database) -> int:
    """Runs the requested command, prints its result and returns the exit
    code: 0 when it worked, 1 when it didn't."""
    if (args.status or args.severity) and not args.list_incidents:
        return _error("--status and --severity only apply to --list-incidents.")
    return _list(args, database)
