"""Long IPv6 addresses in the PDF report: table cells (paragraphs from
_cell, as _table builds them) split an address across lines inside its
column instead of overflowing, and never cut it."""

from __future__ import annotations

from src.reports.pdf import CONTENT_WIDTH, _cell, _table

LONG = "2606:4700:abcd:1234:5678:9abc:def0:1234"


def test_long_ipv6_address_wraps_inside_a_narrow_column() -> None:
    column = 0.2 * CONTENT_WIDTH
    cell = _cell(LONG)
    width, _ = cell.wrap(column, 10_000)
    lines = cell.blPara.lines
    assert len(lines) > 1
    assert width <= column
    assert "".join("".join(line[1]) for line in lines) == LONG


def test_table_with_long_addresses_lays_out() -> None:
    table = _table([["Source IP", "Events"], [LONG, 3], ["2606:4700:abcd:1234::/64", 1]], [0.15, 0.85])
    width, height = table.wrap(CONTENT_WIDTH, 10_000)
    assert width <= CONTENT_WIDTH + 1
    assert height > 0
