"""Report periods and the read-only queries behind a report.

Everything here returns plain Python data (dataclasses, lists, dicts) built
from the existing database tables; src/reports/pdf.py does the layout.
Periods are half-open [start, end) ranges of timezone-aware datetimes.
Events are stored in UTC, so queries convert the bounds to UTC first, but
periods themselves are built in local time -- "yesterday" means the
user's yesterday, not UTC's.
"""

from __future__ import annotations

import logging
import re
import sqlite3
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone, tzinfo
from typing import Dict, List, Optional, Tuple

from src.assets.models import UNKNOWN, Asset
from src.assets.store import AssetFilter, list_assets
from src.database import BlockedIP, Database, Event, ThreatIntelResult
from src.incidents.models import Incident
from src.incidents.store import IncidentFilter, IncidentStore
from src.notifications import CRITICAL_EVENT_TYPES, is_critical_type
from src.web import EVENT_TYPES

logger = logging.getLogger("netsentry.reports")

# dashboard/API range key -> rolling period length ending now
ROLLING_RANGES: Dict[str, timedelta] = {
    "1h": timedelta(hours=1),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}


def local_timezone() -> tzinfo:
    """The machine's current UTC offset, as a fixed-offset tzinfo."""
    return datetime.now().astimezone().tzinfo or timezone.utc


@dataclass(frozen=True)
class ReportPeriod:
    """The time range one report covers, [start, end).

    kind is "daily", "weekly", "custom", or a ROLLING_RANGES key ("24h"
    etc.) for the dashboard's rolling windows. It decides the title and
    the filename -- daily and weekly filenames depend only on the dates
    covered, so a scheduled report already written can be recognized after
    a restart.
    """

    kind: str
    start: datetime
    end: datetime

    @property
    def duration(self) -> timedelta:
        return self.end - self.start

    def previous(self) -> "ReportPeriod":
        """The period of the same length right before this one, for the
        summary's "compared with the previous period" figures."""
        return ReportPeriod(self.kind, self.start - self.duration, self.start)

    @property
    def title(self) -> str:
        start = self.start.strftime("%Y-%m-%d")
        if self.kind == "daily":
            return f"NetSentry daily report: {start}"
        if self.kind == "weekly":
            last_day = (self.end - timedelta(days=1)).strftime("%Y-%m-%d")
            return f"NetSentry weekly report: {start} to {last_day}"
        if self.kind in ROLLING_RANGES:
            return f"NetSentry report: last {_describe_length(self.duration)}"
        return (
            f"NetSentry report: {self.start.strftime('%Y-%m-%d %H:%M')} to "
            f"{self.end.strftime('%Y-%m-%d %H:%M')}"
        )

    @property
    def filename(self) -> str:
        if self.kind in ("daily", "weekly"):
            return f"report_{self.kind}_{self.start.strftime('%Y-%m-%d')}.pdf"
        stamp = "%Y%m%dT%H%M"
        if self.kind in ROLLING_RANGES:
            return f"report_{self.kind}_{self.end.strftime(stamp)}.pdf"
        return f"report_custom_{self.start.strftime(stamp)}_{self.end.strftime(stamp)}.pdf"

    def describe_range(self) -> str:
        """'2026-11-11 00:00 to 2026-11-12 00:00 (UTC+03:00)'."""
        offset = self.start.strftime("%z")
        zone = f"UTC{offset[:3]}:{offset[3:]}" if offset else "UTC"
        return (
            f"{self.start.strftime('%Y-%m-%d %H:%M')} to "
            f"{self.end.strftime('%Y-%m-%d %H:%M')} ({zone})"
        )


def _describe_length(length: timedelta) -> str:
    hours = length.total_seconds() / 3600
    if hours < 48:
        return f"{hours:.0f} hour{'s' if hours != 1 else ''}"
    return f"{hours / 24:.0f} days"


def _midnight(day: date, tz: tzinfo) -> datetime:
    return datetime.combine(day, time(), tzinfo=tz)


def daily_period(day: date, tz: Optional[tzinfo] = None) -> ReportPeriod:
    """The whole local calendar day `day`."""
    tz = tz or local_timezone()
    return ReportPeriod("daily", _midnight(day, tz), _midnight(day + timedelta(days=1), tz))


def weekly_period(first_day: date, tz: Optional[tzinfo] = None) -> ReportPeriod:
    """Seven whole local days starting at `first_day`."""
    tz = tz or local_timezone()
    return ReportPeriod("weekly", _midnight(first_day, tz), _midnight(first_day + timedelta(days=7), tz))


def rolling_period(range_key: str, now: Optional[datetime] = None) -> ReportPeriod:
    """The ROLLING_RANGES window ending at now (the dashboard's ranges).
    Raises KeyError for an unknown range_key."""
    length = ROLLING_RANGES[range_key]
    now = now or datetime.now(local_timezone())
    return ReportPeriod(range_key, now - length, now)


def custom_period(start: datetime, end: datetime) -> ReportPeriod:
    """An arbitrary [start, end) range; naive datetimes are taken as local
    time. Raises ValueError if end isn't after start."""
    tz = local_timezone()
    start = start if start.tzinfo else start.replace(tzinfo=tz)
    end = end if end.tzinfo else end.replace(tzinfo=tz)
    if end <= start:
        raise ValueError("report end must be after its start")
    return ReportPeriod("custom", start, end)


def _utc(moment: datetime) -> datetime:
    """moment in UTC -- events are stored as UTC isoformat strings, and the
    database compares them as plain strings, so bounds must be UTC too."""
    return moment.astimezone(timezone.utc)


def events_by_type(database: Database, period: ReportPeriod) -> Dict[str, int]:
    """Event count per type within the period, in the order of the
    dashboard's EVENT_TYPES (src/web.py, the authoritative list of every
    type a detector can raise), zero-filled. A type in the database that
    isn't in that list (e.g. from an older version) is appended at the end
    rather than dropped."""
    counts = database.event_type_counts(since=_utc(period.start), until=_utc(period.end))
    by_type = {event_type: counts.pop(event_type, 0) for event_type in EVENT_TYPES}
    by_type.update(sorted(counts.items()))
    return by_type


@dataclass
class SourceSummary:
    """One row of the top source IPs table."""

    ip: str
    events: int
    # the event type this IP raised most often, and how many times
    top_type: str
    top_type_events: int


def top_sources(database: Database, period: ReportPeriod, limit: int) -> List[SourceSummary]:
    """The `limit` source IPs with the most events in the period, busiest
    first, each with its most common event type (ties go to the type
    listed first in EVENT_TYPES)."""
    if limit <= 0:
        return []
    order = {event_type: index for index, event_type in enumerate(EVENT_TYPES)}
    summaries: List[SourceSummary] = []
    for ip, count, types in database.top_source_ips(_utc(period.start), _utc(period.end), limit):
        top_type = min(types, key=lambda t: (-types[t], order.get(t, len(order)), t))
        summaries.append(SourceSummary(ip, count, top_type, types[top_type]))
    return summaries


@dataclass
class Timeline:
    """Event volume over the period: bucket start times (in the period's
    timezone) and the number of events in each."""

    bucket_seconds: int
    starts: List[datetime]
    counts: List[int]


def _bucket_seconds(length: timedelta) -> int:
    """A bucket size that gives a readable number of bars: 5-minute buckets
    for an hour, hourly for a day, 6-hourly for a week, daily for a month,
    weekly beyond that."""
    seconds = length.total_seconds()
    if seconds <= 2 * 3600:
        return 300
    if seconds <= 2 * 86400:
        return 3600
    if seconds <= 14 * 86400:
        return 6 * 3600
    if seconds <= 92 * 86400:
        return 86400
    return 7 * 86400


def timeline(database: Database, period: ReportPeriod) -> Timeline:
    """Events per time bucket across the whole period, zero-filled; buckets
    start at period.start, the last one may be cut short by period.end."""
    bucket = _bucket_seconds(period.duration)
    count = max(1, -(-int(period.duration.total_seconds()) // bucket))
    counts = [0] * count
    first = period.start.timestamp()
    for moment, _ in database.get_event_times_since(_utc(period.start), _utc(period.end)):
        index = int((moment.timestamp() - first) // bucket)
        if 0 <= index < count:
            counts[index] += 1
    starts = [period.start + timedelta(seconds=i * bucket) for i in range(count)]
    return Timeline(bucket, starts, counts)


# the tags src/geoip.py appends to event details: "[GeoIP: <description>]"
# for the source, "[GeoIP destination <ip>: <description>]" for the
# destination, where the description contains "<Country> (<ISO code>)"
_GEOIP_TAG = re.compile(r"\[GeoIP(?P<destination> destination [^:\]]+)?: (?P<description>[^\]]*)\]")
_COUNTRY = re.compile(r"(?:^|, )(?P<name>[^,]+?) \((?P<code>[A-Z]{2})\)")


def _country_of(description: str) -> Optional[str]:
    match = _COUNTRY.search(description)
    return f"{match.group('name')} ({match.group('code')})" if match else None


def countries(database: Database, period: ReportPeriod) -> List[Tuple[str, int]]:
    """(country, event count) for events in the period that carry GeoIP
    data, most events first. Each event counts once: for its source's
    country, or its destination's when the source has none (the usual
    case for beaconing and exfiltration, where the source is internal).
    Empty when GeoIP enrichment is off or found nothing -- the report then
    leaves the section out."""
    counts: Counter = Counter()
    for details in database.get_event_details_containing(_utc(period.start), _utc(period.end), "[GeoIP"):
        source: Optional[str] = None
        destination: Optional[str] = None
        for tag in _GEOIP_TAG.finditer(details):
            country = _country_of(tag.group("description"))
            if tag.group("destination"):
                destination = destination or country
            else:
                source = source or country
        country = source or destination
        if country:
            counts[country] += 1
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))


# what counts as a notable threat intel result: AbuseIPDB's own docs treat
# a confidence score of 25%+ as worth a look; one VirusTotal engine calling
# an IP malicious already is
ABUSEIPDB_NOTABLE_SCORE = 25
VIRUSTOTAL_NOTABLE_MALICIOUS = 1
MAX_FLAGGED_IPS = 25


@dataclass
class FlaggedIP:
    """One row of the threat intelligence section."""

    intel: ThreatIntelResult
    # events this IP raised in the period (0 for a destination IP that was
    # only looked up, e.g. by beaconing or exfiltration)
    events: int


def flagged_ips(database: Database, period: ReportPeriod) -> List[FlaggedIP]:
    """IPs active in the period whose cached AbuseIPDB/VirusTotal results
    are notable, worst first, capped at MAX_FLAGGED_IPS. Empty when threat
    intel is off, found nothing notable, or the cache table can't be read
    -- the report then leaves the section out."""
    try:
        rows = database.get_flagged_threat_intel(
            _utc(period.start),
            _utc(period.end),
            ABUSEIPDB_NOTABLE_SCORE,
            VIRUSTOTAL_NOTABLE_MALICIOUS,
            MAX_FLAGGED_IPS,
        )
    except sqlite3.Error:
        logger.warning("Could not read the threat intel cache; leaving it out of the report", exc_info=True)
        return []
    return [FlaggedIP(intel, events) for intel, events in rows]


@dataclass
class BlockSummary:
    """The blocked IPs section."""

    # every block in place when the report is generated
    current: List[BlockedIP]
    # the blocks among those that were applied during the period
    during_period: List[BlockedIP]

    def __bool__(self) -> bool:
        return bool(self.current)


def blocks(database: Database, period: ReportPeriod) -> BlockSummary:
    """Auto-block's currently active blocks, and which of them were applied
    during the period. blocked_ips only holds *active* blocks (a row is
    deleted once its block is lifted), so a block applied and lifted again
    within the period doesn't show up. Empty when auto-block is off or
    nothing is blocked -- the report then leaves the section out."""
    try:
        current = database.get_blocked_ips()
    except sqlite3.Error:
        logger.warning("Could not read blocked IPs; leaving them out of the report", exc_info=True)
        return BlockSummary([], [])
    during = [b for b in current if period.start <= b.blocked_at < period.end]
    return BlockSummary(current, during)


def critical_types() -> List[str]:
    """Every critical event type, sorted: CRITICAL_EVENT_TYPES plus the
    types of loaded plugins configured with treat_as_critical."""
    types = set(CRITICAL_EVENT_TYPES)
    if "src.plugins.registry" in sys.modules:
        from src.plugins import registry

        types.update(entry.event_type for entry in registry.registered() if entry.critical)
    return sorted(types)


def notable_events(database: Database, period: ReportPeriod, limit: int) -> List[Event]:
    """The period's most notable events: critical ones (CRITICAL_EVENT_TYPES
    in src/notifications.py, the same set that drives notifications, plus
    critical plugins' types) first, newest first within each group, capped
    at `limit`."""
    if limit <= 0:
        return []
    return database.get_notable_events(_utc(period.start), _utc(period.end), critical_types(), limit)


@dataclass
class Summary:
    """The summary section's figures, for the period and the previous
    period of the same length."""

    total_events: int
    critical_events: int
    distinct_sources: int
    previous_total_events: int
    previous_critical_events: int
    previous_distinct_sources: int


def _critical(by_type: Dict[str, int]) -> int:
    return sum(count for event_type, count in by_type.items() if is_critical_type(event_type))


def summary(database: Database, period: ReportPeriod, by_type: Optional[Dict[str, int]] = None) -> Summary:
    """Totals for the period and the one before it. by_type, if the caller
    already has the period's events_by_type(), saves querying it again."""
    current = by_type if by_type is not None else events_by_type(database, period)
    previous_period = period.previous()
    previous = events_by_type(database, previous_period)
    return Summary(
        total_events=sum(current.values()),
        critical_events=_critical(current),
        distinct_sources=database.count_distinct_sources(_utc(period.start), _utc(period.end)),
        previous_total_events=sum(previous.values()),
        previous_critical_events=_critical(previous),
        previous_distinct_sources=database.count_distinct_sources(
            _utc(previous_period.start), _utc(previous_period.end)
        ),
    )


# rows of the report's incidents table
MAX_INCIDENTS = 15


def incidents(database: Database, period: ReportPeriod, limit: int = MAX_INCIDENTS) -> Tuple[List[Incident], int]:
    """The highest-scoring incidents with events in the period, and how
    many there are. False positives are left out."""
    window = IncidentFilter(since=_utc(period.start), until=_utc(period.end), exclude_false_positives=True)
    return IncidentStore(database).list(window, limit=limit, sort="score")


# rows of the report's devices table
MAX_DEVICES = 20


@dataclass
class DeviceSummary:
    """The report's devices: unknown ones first, then those new in the
    period, at most MAX_DEVICES; the counts are of all of them."""

    shown: List[Asset] = field(default_factory=list)
    new: int = 0
    unknown: int = 0


def devices(database: Database, period: ReportPeriod, limit: int = MAX_DEVICES) -> DeviceSummary:
    """Devices first seen in the period, and every device that is still
    unknown at the time of the report."""
    window = AssetFilter(first_since=period.start.timestamp(), first_until=period.end.timestamp() - 1e-6)
    with database.transaction() as conn:
        unknown, unknown_count = list_assets(conn, AssetFilter(state=UNKNOWN), 0.0, limit, sort="first_seen")
        new, new_count = list_assets(conn, window, 0.0, limit, sort="state")
    shown = {asset.id: asset for asset in [*unknown, *new]}
    return DeviceSummary(list(shown.values())[:limit], new_count, unknown_count)


@dataclass
class ReportData:
    """Everything one report shows -- what src/reports/pdf.py lays out."""

    period: ReportPeriod
    generated_at: datetime
    summary: Summary
    by_type: Dict[str, int]
    timeline: Timeline
    top_sources: List[SourceSummary]
    countries: List[Tuple[str, int]]
    flagged_ips: List[FlaggedIP]
    blocks: BlockSummary
    notable_events: List[Event]
    # incidents active in the period, highest score first, and how many
    # there are in all; empty when incidents are disabled
    incidents: List[Incident] = field(default_factory=list)
    total_incidents: int = 0
    # devices first seen in the period and those nobody reviewed yet; empty
    # without a device inventory
    devices: DeviceSummary = field(default_factory=DeviceSummary)

    @property
    def is_empty(self) -> bool:
        """True if no events were detected in the period."""
        return self.summary.total_events == 0


def collect_report_data(
    database: Database,
    period: ReportPeriod,
    max_notable_events: int = 20,
    top_n_sources: int = 10,
    generated_at: Optional[datetime] = None,
) -> ReportData:
    """Runs every report query for the period."""
    by_type = events_by_type(database, period)
    top_incidents, total_incidents = incidents(database, period)
    return ReportData(
        period=period,
        generated_at=generated_at or datetime.now(period.end.tzinfo),
        summary=summary(database, period, by_type),
        by_type=by_type,
        timeline=timeline(database, period),
        top_sources=top_sources(database, period, top_n_sources),
        countries=countries(database, period),
        flagged_ips=flagged_ips(database, period),
        blocks=blocks(database, period),
        notable_events=notable_events(database, period, max_notable_events),
        incidents=top_incidents,
        total_incidents=total_incidents,
        devices=devices(database, period),
    )
