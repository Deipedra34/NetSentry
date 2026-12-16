"""Tests for the live stream's session checks (src/live_stream/sessions.py)."""

from __future__ import annotations

from src import auth
from src.database import Database
from src.live_stream.sessions import (
    REASON_DELETED,
    REASON_DISABLED,
    REASON_EXPIRED,
    REASON_IDLE,
    SessionActivity,
    SessionGuard,
)
from tests.auth_helpers import add_user

KEY = (1, 1000.0)


def _guard(db: Database, activity: SessionActivity, user_id: int = 1) -> SessionGuard:
    return SessionGuard(
        database=db,
        activity=activity,
        key=KEY,
        user_id=user_id,
        started=1000.0,
        lifetime_seconds=8 * 3600,
        idle_seconds=3600,
        recheck_seconds=30,
    )


def test_activity_is_only_kept_for_sessions_with_a_stream() -> None:
    activity = SessionActivity()
    activity.touch(KEY, 50.0)
    assert activity.last_seen(KEY) is None
    activity.open(KEY, 10.0)
    activity.touch(KEY, 50.0)
    activity.touch(KEY, 40.0)  # never goes backwards
    activity.touch(None, 99.0)
    assert activity.last_seen(KEY) == 50.0
    activity.open(KEY, 20.0)  # a second tab of the same browser
    assert len(activity) == 1
    activity.close(KEY)
    assert activity.last_seen(KEY) == 50.0
    activity.close(KEY)
    assert activity.last_seen(KEY) is None
    activity.close(KEY)  # closing an unknown session is harmless
    assert len(activity) == 0


def test_a_fresh_session_passes(in_memory_db: Database) -> None:
    add_user(in_memory_db, "alice", "viewer")
    activity = SessionActivity()
    activity.open(KEY, 1000.0)
    guard = _guard(in_memory_db, activity)
    assert guard.due(1000.0)
    assert guard.check(1010.0) is None
    assert guard.next_check == 1040.0
    assert not guard.due(1039.0)
    assert guard.due(1040.0)


def test_idle_timeout_counts_from_the_last_real_request(in_memory_db: Database) -> None:
    add_user(in_memory_db, "alice", "viewer")
    activity = SessionActivity()
    activity.open(KEY, 1000.0)
    guard = _guard(in_memory_db, activity)
    assert guard.check(1000.0 + 3599) is None
    assert guard.check(1000.0 + 3600) == REASON_IDLE
    # another request from the session pushes the deadline out
    activity.touch(KEY, 1000.0 + 3000)
    assert guard.check(1000.0 + 3600) is None
    assert guard.check(1000.0 + 6600) == REASON_IDLE


def test_idle_falls_back_to_the_sign_in_time(in_memory_db: Database) -> None:
    add_user(in_memory_db, "alice", "viewer")
    guard = _guard(in_memory_db, SessionActivity())
    assert guard.check(1000.0 + 3600) == REASON_IDLE


def test_absolute_lifetime(in_memory_db: Database) -> None:
    add_user(in_memory_db, "alice", "viewer")
    activity = SessionActivity()
    activity.open(KEY, 1000.0)
    guard = _guard(in_memory_db, activity)
    activity.touch(KEY, 1000.0 + 8 * 3600)
    assert guard.check(1000.0 + 8 * 3600) == REASON_EXPIRED


def test_disabled_and_deleted_users(in_memory_db: Database) -> None:
    add_user(in_memory_db, "alice", "admin")
    add_user(in_memory_db, "victor", "viewer")
    activity = SessionActivity()
    activity.open(KEY, 1000.0)
    guard = _guard(in_memory_db, activity, user_id=2)
    assert guard.check(1010.0) is None
    auth.set_account_disabled(in_memory_db, "victor", True)
    assert guard.check(1020.0) == REASON_DISABLED
    auth.set_account_disabled(in_memory_db, "victor", False)
    auth.delete_account(in_memory_db, "victor")
    assert guard.check(1030.0) == REASON_DELETED
