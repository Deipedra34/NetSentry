"""The incident commands of main.py: --list-incidents, --show-incident,
--rebuild-incidents and --set-incident-status. None of them starts packet
capture."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone

from src.config import Config
from src.database import Database
from src.incidents import analyst
from src.incidents.models import ANALYST_STATUSES, SYSTEM_STATUSES, Incident
from src.incidents.rebuild import RebuildRefused, rebuild_incidents
from src.incidents.scoring import SEVERITIES
from src.incidents.stages import stage_label
from src.incidents.store import MAX_PAGE_SIZE, IncidentFilter, IncidentStore
from src.siem.sanitize import clean_text

DEFAULT_LIMIT = 50
# linked events --show-incident prints
SHOWN_EVENTS = 20


def add_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group(
        "incidents",
        "Look at and manage incidents and exit (see README.md 'Incident Correlation'). Never starts packet capture.",
    )
    commands = group.add_mutually_exclusive_group()
    commands.add_argument("--list-incidents", action="store_true", help="List incidents, most recent first.")
    commands.add_argument("--show-incident", type=int, metavar="ID", help="Show one incident in full.")
    commands.add_argument(
        "--set-incident-status", nargs=2, metavar=("ID", "STATUS"),
        help=f"Set an incident's analyst status: {', '.join(ANALYST_STATUSES)}.",
    )
    commands.add_argument(
        "--rebuild-incidents", action="store_true",
        help="Recompute every incident from the stored events, keeping analyst statuses and notes. "
        "Stop NetSentry first.",
    )
    group.add_argument("--status", choices=SYSTEM_STATUSES, help="Only --list-incidents with this status.")
    group.add_argument("--severity", choices=SEVERITIES, help="Only --list-incidents with this severity.")


def wants_command(args: argparse.Namespace) -> bool:
    return bool(
        args.list_incidents or args.show_incident is not None or args.set_incident_status or args.rebuild_incidents
        or args.status or args.severity
    )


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


def _show(incident_id: int, database: Database) -> int:
    incidents = IncidentStore(database)
    incident = incidents.get(incident_id)
    if incident is None:
        return _error(f"there is no incident {incident_id}.")
    score = incident.score
    print(f"Incident #{incident.id}: {incident.title}")
    print(f"  Severity:  {incident.severity} (score {score.total}/100)")
    print(f"             base {score.base}, stages {score.stages}, volume {score.volume}, "
          f"threat intel {score.intel}, progression {score.progression}")
    print(f"  Status:    {incident.status}, analyst: {incident.analyst_status}")
    print(f"  Seen:      {_time(incident.first_seen)} to {_time(incident.last_seen)}")
    if incident.closed_at is not None:
        print(f"  Closed:    {_time(incident.closed_at)}")
    if incident.pivot_from is not None:
        print(f"  Follows:   incident #{incident.pivot_from}")
    followed_by = incidents.pivots(incident_id)
    if followed_by:
        print(f"  Led to:    {', '.join(f'incident #{other}' for other in followed_by)}")
    print("  Stages:")
    for row in incidents.timeline(incident_id):
        first = _time(datetime.fromisoformat(row["first"]))
        print(f"    {first}  {stage_label(row['stage'])}, {row['events']} event(s)")
    events, total = incidents.events(incident_id, limit=SHOWN_EVENTS)
    print(f"  Events:    {incident.event_count} counted, {total} linked")
    for event in events:
        when = _time(datetime.fromisoformat(event["timestamp"]))
        print(f"    #{event['id']} {when}  {event['event_type']} {clean_text(event['source_ip'], 64)}  "
              f"{clean_text(event['details'], 200)}")
    if total > len(events):
        print(f"    ... {total - len(events)} more")
    if incident.note:
        print("  Note:")
        for line in incident.note.splitlines():
            print(f"    {line}")
    for entry in incidents.audit(incident_id):
        print(f"  Audit:     {_time(entry.timestamp)}  {entry.actor}  {entry.action}  {entry.details}")
    return 0


def _set_status(incident_text: str, status: str, database: Database) -> int:
    if not incident_text.isdecimal() or len(incident_text) > 18:
        return _error(f"{incident_text!r} is not an incident id.")
    try:
        incident = analyst.set_status(database, int(incident_text), status, analyst.ACTOR_CLI)
    except ValueError as exc:
        return _error(f"{exc}.")
    except analyst.IncidentNotFound:
        return _error(f"there is no incident {incident_text}.")
    print(f"Incident #{incident.id} is now {incident.analyst_status}.")
    return 0


def _rebuild(config: Config, database: Database) -> int:
    plugin_host = None
    if config.plugins.enabled:
        # plugin events get their stage and level from the loaded plugin,
        # as they did live
        from src.plugins.host import build_plugin_host

        plugin_host = build_plugin_host(config)
    try:
        result = rebuild_incidents(database, config, datetime.now(timezone.utc))
    except RebuildRefused as exc:
        return _error(f"{exc}.")
    finally:
        if plugin_host is not None:
            plugin_host.teardown()
    print(f"Rebuilt {result.incidents} incident(s) from {result.events} event(s); "
          f"analyst status and notes kept on {result.kept}.")
    return 0


def run_command(args: argparse.Namespace, config: Config, database: Database) -> int:
    """Runs the requested command, prints its result and returns the exit
    code: 0 when it worked, 1 when it didn't."""
    if (args.status or args.severity) and not args.list_incidents:
        return _error("--status and --severity only apply to --list-incidents.")
    if args.show_incident is not None:
        return _show(args.show_incident, database)
    if args.set_incident_status:
        number, status = args.set_incident_status
        return _set_status(number, status, database)
    if args.rebuild_incidents:
        return _rebuild(config, database)
    return _list(args, database)
