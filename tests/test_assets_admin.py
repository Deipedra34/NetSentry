"""Changing a device's state, label and note (src/assets/admin.py)."""

from __future__ import annotations

from typing import Iterator, List, Tuple

import pytest

from src.assets import admin, store
from src.assets.models import Asset
from src.database import Database
from tests.assets_helpers import ALICE, BOB, PHONE, START


@pytest.fixture
def database() -> Iterator[Database]:
    with Database(":memory:") as opened:
        with opened.transaction() as conn:
            store.save_asset(conn, Asset("eth0", ALICE, START, START))
            store.save_asset(conn, Asset("eth0", BOB, START, START))
            store.save_asset(conn, Asset("eth0", PHONE, START, START, state="ignored"))
        yield opened


def audit(database: Database, target: str = f"{ALICE} on eth0") -> List[Tuple[str, str, str]]:
    with database.transaction() as conn:
        return [(entry.actor, entry.action, entry.details) for entry in store.audit_for(conn, target)]


def test_the_state_machine_is_audited(database: Database) -> None:
    assert admin.set_state(database, 1, "approved", "alice").approved_by == "alice"
    admin.set_state(database, 1, "approved", "bob")  # no change, no entry
    assert admin.set_state(database, 1, "ignored", "bob").approved_by is None
    assert admin.set_state(database, 1, "unknown", "cli").state == "unknown"
    assert audit(database) == [
        ("cli", "unapprove", "ignored -> unknown"), ("bob", "ignore", "approved -> ignored"),
        ("alice", "approve", "unknown -> approved"),
    ]


@pytest.mark.parametrize("state", ["", "deleted", "Approved"])
def test_other_states_are_refused(database: Database, state: str) -> None:
    with pytest.raises(ValueError, match="state must be"):
        admin.set_state(database, 1, state, "alice")
    assert audit(database) == []


def test_label_and_note_are_cleaned_and_limited(database: Database) -> None:
    label = " TV\x00\x1b[31m\nin\u202e the kitchen "
    assert admin.set_label(database, 1, label, "alice").label == "TV [31m in the kitchen"
    assert admin.set_note(database, 1, "two\r\nlines\x07\u200b ", "alice").note == "two\nlines"
    assert admin.set_label(database, 1, "x" * 100, "alice").label == "x" * 100
    for call, limit in ((admin.set_label, 100), (admin.set_note, 1000)):
        with pytest.raises(ValueError, match=f"at most {limit}"):
            call(database, 1, "x" * (limit + 1), "alice")
        with pytest.raises(ValueError, match="must be text"):
            call(database, 1, None, "alice")
    assert admin.set_label(database, 1, "", "alice").label == ""
    assert [entry[1:] for entry in audit(database)] == [
        ("set_label", "cleared"), ("set_label", "x" * 100), ("set_note", "9 characters"),
        ("set_label", "TV [31m in the kitchen"),
    ]


def test_an_unknown_id(database: Database) -> None:
    with pytest.raises(admin.AssetNotFound):
        admin.set_state(database, 99, "approved", "alice")


def test_approve_all_is_one_audited_action(database: Database) -> None:
    assert admin.approve_all(database, "alice") == 2
    assert admin.approve_all(database, "alice") == 0
    with database.transaction() as conn:
        assert [(asset.state, asset.approved_by) for asset in store.load_assets(conn)] == [
            ("approved", "alice"), ("approved", "alice"), ("ignored", None),
        ]
    assert audit(database, admin.ALL_UNKNOWN) == [("alice", "approve_all", "2 device(s) approved")]
