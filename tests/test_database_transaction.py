"""Database.transaction() (src/database.py)."""

from __future__ import annotations

import pytest

from src.database import Database


def test_a_block_is_committed() -> None:
    database = Database(":memory:")
    with database.transaction() as conn:
        conn.execute("CREATE TABLE t (x INTEGER)")
        conn.execute("INSERT INTO t VALUES (1)")
    with database.transaction() as conn:
        assert conn.execute("SELECT COUNT(*) FROM t").fetchone()[0] == 1


def test_an_exception_rolls_the_block_back() -> None:
    database = Database(":memory:")
    with database.transaction() as conn:
        conn.execute("CREATE TABLE t (x INTEGER)")
    with pytest.raises(RuntimeError), database.transaction() as conn:
        conn.execute("INSERT INTO t VALUES (1)")
        conn.execute("INSERT INTO t VALUES (2)")
        raise RuntimeError("boom")
    with database.transaction() as conn:
        assert conn.execute("SELECT COUNT(*) FROM t").fetchone()[0] == 0
