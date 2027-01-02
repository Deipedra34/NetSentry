"""What people change about a device: its state, label and note. Every
change is one transaction with its audit entry. There is deliberately no
way to delete a device or to change what was observed."""

from __future__ import annotations

import sqlite3
import unicodedata
from typing import Callable

from src.assets import store
from src.assets.models import APPROVED, IGNORED, STATES, UNKNOWN, Asset
from src.block_management import printable
from src.database import AuditEntry, Database

ACTOR_CLI = "cli"
MAX_LABEL_LENGTH = 100
MAX_NOTE_LENGTH = 1000
_ACTIONS = {APPROVED: "approve", UNKNOWN: "unapprove", IGNORED: "ignore"}
# the audit target of approve_all()
ALL_UNKNOWN = "all unknown devices"


class AssetNotFound(LookupError):
    """There is no device with that id."""


def target(asset: Asset) -> str:
    """What the audit log calls a device."""
    return f"{asset.mac} on {asset.segment}"


def clean_note(text: str) -> str:
    """text without control and invisible characters, line breaks kept."""
    kept = "".join(
        char for char in text.replace("\r\n", "\n")
        if char == "\n" or unicodedata.category(char) not in ("Cc", "Cf", "Zl", "Zp")
    )
    return kept.strip()


def _audit(conn: sqlite3.Connection, actor: str, action: str, on: str, details: str) -> None:
    store.add_audit(conn, AuditEntry(actor=actor, action=action, target=on, result="success", details=details))


def _change(database: Database, asset_id: int, apply: Callable[[sqlite3.Connection, Asset], None]) -> Asset:
    with database.transaction() as conn:
        asset = store.get_asset(conn, asset_id)
        if asset is None:
            raise AssetNotFound(asset_id)
        apply(conn, asset)
        changed = store.get_asset(conn, asset_id)
        assert changed is not None  # nosec B101 - nothing deletes devices
        return changed


def set_state(database: Database, asset_id: int, state: str, actor: str) -> Asset:
    """Approves a device, ignores it, or takes that back ("unknown").
    Raises ValueError for another state."""
    if state not in STATES:
        raise ValueError(f"state must be one of: {', '.join(STATES)}")

    def apply(conn: sqlite3.Connection, asset: Asset) -> None:
        if asset.state == state:
            return
        conn.execute(
            "UPDATE assets SET state = ?, approved_by = ? WHERE id = ?",
            (state, actor if state == APPROVED else None, asset_id),
        )
        _audit(conn, actor, _ACTIONS[state], target(asset), f"{asset.state} -> {state}")

    return _change(database, asset_id, apply)


def _set_text(database: Database, asset_id: int, column: str, text: str, limit: int, actor: str) -> Asset:
    if len(text) > limit:
        raise ValueError(f"{column} must be at most {limit} characters")

    def apply(conn: sqlite3.Connection, asset: Asset) -> None:
        if getattr(asset, column) == text:
            return
        conn.execute(f"UPDATE assets SET {column} = ? WHERE id = ?", (text, asset_id))
        # a note may be private, and the audit log is never cleaned up
        shown = f"{len(text)} characters" if column == "note" else text
        _audit(conn, actor, f"set_{column}", target(asset), shown if text else "cleared")

    return _change(database, asset_id, apply)


def set_label(database: Database, asset_id: int, label: object, actor: str) -> Asset:
    """Replaces the label, one line of plain text; empty clears it."""
    if not isinstance(label, str):
        raise ValueError("label must be text")
    return _set_text(database, asset_id, "label", printable(label, len(label)), MAX_LABEL_LENGTH, actor)


def set_note(database: Database, asset_id: int, note: object, actor: str) -> Asset:
    """Replaces the note, plain text with line breaks; empty clears it."""
    if not isinstance(note, str):
        raise ValueError("note must be text")
    return _set_text(database, asset_id, "note", clean_note(note), MAX_NOTE_LENGTH, actor)


def approve_all(database: Database, actor: str) -> int:
    """Approves every unknown device, as one audited action. Returns how
    many there were."""
    with database.transaction() as conn:
        count = conn.execute(
            "UPDATE assets SET state = ?, approved_by = ? WHERE state = ?", (APPROVED, actor, UNKNOWN)
        ).rowcount
        if count:
            _audit(conn, actor, "approve_all", ALL_UNKNOWN, f"{count} device(s) approved")
        return int(count)
