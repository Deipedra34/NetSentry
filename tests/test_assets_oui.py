"""The vendor lookup (src/assets/oui.py), with a tiny made-up registry."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from src.assets import oui
from src.assets.oui import OuiError, OuiTable, load_oui, parse_registry, read_registry

HEADER = "Registry,Assignment,Organization Name,Organization Address"
LARGE = f"""{HEADER}
MA-L,0011AA,Example Large Inc,Somewhere
MA-L,0011BB,"Example, Quoted Ltd",Somewhere
"""


def test_parse_registry() -> None:
    entries = parse_registry(LARGE.splitlines())
    assert entries == {"0011aa": "Example Large Inc", "0011bb": "Example, Quoted Ltd"}


def test_malformed_rows_are_skipped() -> None:
    rows = [HEADER, "MA-L,0011A,Too short,x", "MA-L,0011GG,Not hex,x", "MA-X,0011AA,Other registry,x", "MA-L",
            "", "MA-L,0011CC,,No name", "MA-M,0011AA1,Medium,x"]
    assert parse_registry(rows) == {"0011aa1": "Medium"}


@pytest.mark.parametrize("text", ["", "<html>not found</html>", "a,b,c\n1,2,3"])
def test_other_files_are_refused(text: str) -> None:
    with pytest.raises(OuiError):
        parse_registry(text.splitlines())


def test_vendor_names_are_cleaned_and_capped() -> None:
    entries = parse_registry([HEADER, "MA-L,0011AA,Evil\x1b[31m\tCo " + "x" * 200 + ",y"])
    assert entries["0011aa"].startswith("Evil [31m Co x")
    assert len(entries["0011aa"]) == oui.MAX_VENDOR_LENGTH


def test_too_many_entries(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(oui, "MAX_ENTRIES", 1)
    with pytest.raises(OuiError, match="entries"):
        parse_registry(LARGE.splitlines())


def test_oversized_field_is_a_clean_error() -> None:
    with pytest.raises(OuiError, match="not a CSV"):
        parse_registry([HEADER, "MA-L,0011AA," + "x" * 200_000])


def test_read_registry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "oui.csv"
    path.write_text(LARGE, encoding="utf-8")
    assert len(read_registry(path)) == 2
    monkeypatch.setattr(oui, "MAX_FILE_BYTES", 10)
    with pytest.raises(OuiError, match="larger"):
        read_registry(path)


def test_longest_prefix_wins() -> None:
    table = OuiTable({"0011aa": "Large", "0011aa1": "Medium", "0011aa123": "Small"})
    assert len(table) == 3
    assert table.lookup("00:11:aa:12:34:56") == "Small"
    assert table.lookup("00:11:aa:13:00:00") == "Medium"
    assert table.lookup("00:11:aa:20:00:00") == "Large"
    assert table.lookup("00:11:bb:00:00:00") is None


def test_randomized_macs_have_no_vendor() -> None:
    # even if the made-up prefix happens to be in the table
    assert OuiTable({"0211aa": "Someone"}).lookup("02:11:aa:00:00:01") is None


def test_empty_table_knows_nothing() -> None:
    assert OuiTable().lookup("00:11:aa:00:00:01") is None


def test_load_merges_files_and_skips_broken_ones(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    (tmp_path / "oui.csv").write_text(LARGE, encoding="utf-8")
    (tmp_path / "mam.csv").write_text(f"{HEADER}\nMA-M,0011AA1,Medium,x\n", encoding="utf-8")
    (tmp_path / "bad.csv").write_text("hello", encoding="utf-8")
    names = ("oui.csv", "mam.csv", "bad.csv", "missing.csv")
    with caplog.at_level(logging.INFO, logger="netsentry.assets"):
        table = load_oui(str(tmp_path / name) for name in names)
    assert table.lookup("00:11:aa:1f:00:00") == "Medium"
    assert table.lookup("00:11:aa:2f:00:00") == "Example Large Inc"
    assert [record.levelname for record in caplog.records] == ["WARNING"]
    assert "bad.csv" in caplog.text


def test_without_data_one_hint_is_logged(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="netsentry.assets"):
        table = load_oui([str(tmp_path / "a.csv"), str(tmp_path / "b.csv")])
    assert len(table) == 0
    assert len(caplog.records) == 1 and "--update-oui" in caplog.text
