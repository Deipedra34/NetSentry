"""The CSV export (src/assets/export.py and /api/devices.csv)."""

from __future__ import annotations

import csv
import io
from typing import Any

import pytest

from src.assets import admin
from src.assets.export import COLUMNS, safe_cell, write_csv
from src.assets.models import Asset
from src.database import Database
from src.web import create_app
from tests.assets_helpers import ALICE, START
from tests.auth_helpers import add_user, make_app
from tests.test_assets_api import fill


@pytest.mark.parametrize("value, cell", [
    ("=HYPERLINK(1)", "'=HYPERLINK(1)"), ("+1", "'+1"), ("-1", "'-1"), ("@SUM", "'@SUM"), ("\tx", "'\tx"),
    ("\rx", "'\rx"), ("plain = text", "plain = text"), (None, ""), (True, "yes"), (False, "no"),
])
def test_cells_are_never_formulas(value: Any, cell: str) -> None:
    assert safe_cell(value) == cell


def rows(text: str) -> Any:
    return list(csv.DictReader(io.StringIO(text, newline="")))


def test_hostile_text_stays_in_its_cell() -> None:
    output = io.StringIO()
    write_csv([Asset("eth0", ALICE, START, START, hostname='=cmd|"/c calc"!A1', label='a","b', note="x\n=1")], output)
    row = rows(output.getvalue())[0]
    assert row["hostname"] == '\'=cmd|"/c calc"!A1' and row["label"] == 'a","b' and row["note"] == "x\n=1"


def test_the_download() -> None:
    database = Database(":memory:")
    fill(database)
    admin.set_label(database, 2, "@home", "cli")
    client = create_app(database).test_client()
    response = client.get("/api/devices.csv?interface=eth0&sort=mac")
    assert response.headers["Content-Type"] == "text/csv; charset=utf-8"
    assert response.headers["Content-Disposition"].startswith("attachment")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    table = rows(response.text)
    assert tuple(table[0]) == COLUMNS and len(table) == 3
    assert (table[1]["label"], table[1]["ip_addresses"], table[1]["services"]) == (
        "'@home", "fe80::a 192.0.2.10", "tcp/22 tcp/443"
    )
    assert table[0]["roles"] == "gateway" and table[1]["first_seen"] == "2027-01-15T08:00:00+00:00"
    assert client.get("/api/devices.csv?state=x").status_code == 400


def test_the_download_needs_a_login(tmp_path: Any) -> None:
    database = Database(":memory:")
    add_user(database, "alice")
    assert make_app(database, tmp_path).test_client().get("/api/devices.csv").status_code == 401
