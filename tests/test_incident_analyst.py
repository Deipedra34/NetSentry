"""Analyst changes to incidents (src/incidents/analyst.py)."""

from __future__ import annotations

import pytest

from src.database import Database
from src.incidents import store
from src.incidents.analyst import IncidentNotFound, set_note, set_status
from src.incidents.store import IncidentStore
from tests.incident_helpers import incident


def _database() -> Database:
    database = Database(":memory:")
    with database.transaction() as conn:
        store.insert_incident(conn, incident())
    return database


def test_a_status_change_is_stored_and_audited() -> None:
    database = _database()
    assert set_status(database, 1, "acknowledged", "alice").analyst_status == "acknowledged"
    set_status(database, 1, "false_positive", "bob")
    assert IncidentStore(database).get(1).analyst_status == "false_positive"
    assert [(e.actor, e.details) for e in IncidentStore(database).audit(1)] == [
        ("bob", "acknowledged -> false_positive"), ("alice", "new -> acknowledged"),
    ]


def test_a_note_is_cleaned_and_audited_without_its_text() -> None:
    database = _database()
    set_note(database, 1, " secret\x07 remark ", "alice")
    assert IncidentStore(database).get(1).note == "secret remark"
    set_note(database, 1, "", "alice")
    assert IncidentStore(database).get(1).note == ""
    entries = IncidentStore(database).audit(1)
    assert [e.details for e in entries] == ["cleared", "13 characters"]


def test_bad_values_and_unknown_incidents_are_refused() -> None:
    database = _database()
    with pytest.raises(ValueError, match="must be one of"):
        set_status(database, 1, "closed", "alice")
    with pytest.raises(ValueError, match="must be text"):
        set_note(database, 1, ["x"], "alice")
    with pytest.raises(IncidentNotFound):
        set_status(database, 99, "resolved", "alice")
    assert IncidentStore(database).audit(1) == []
