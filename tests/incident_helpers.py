"""Shared helpers for the incident tests: synthetic events and incidents."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from src.config import IncidentsConfig
from src.database import Database, Event
from src.incidents.correlator import Correlator
from src.incidents.models import Incident

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def at(seconds: float) -> datetime:
    """T0 plus seconds."""
    return T0 + timedelta(seconds=seconds)


def log(database: Database, event_type: str, source_ip: str, seconds: float = 0.0, details: str = "x") -> Event:
    """Writes a synthetic event and returns it with its id."""
    return database.log_event(Event(event_type=event_type, source_ip=source_ip, details=details,
                                    timestamp=at(seconds)))


def incident(**values: Any) -> Incident:
    """An incident with sensible defaults, overridden by values."""
    base: dict = {"actor_key": "ip:192.0.2.1", "first_event_id": 1, "first_seen": T0, "last_seen": T0,
                  "stages": ["reconnaissance"], "event_count": 1}
    base.update(values)
    return Incident(**base)


def correlator(database: Database, **settings: Any) -> Correlator:
    """A correlator with the default settings, overridden by settings."""
    return Correlator(database, IncidentsConfig(**settings))


def feed(target: Correlator, event_type: str, source_ip: str, seconds: float = 0.0, details: str = "x") -> list:
    """Logs a synthetic event and correlates it; returns the changes."""
    return target.process(log(target.database, event_type, source_ip, seconds, details))
