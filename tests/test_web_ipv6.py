"""The dashboard and blocks page with IPv6: the new event types have
colors and badges, addresses wrap instead of being cut off and carry their
full value as an escaped tooltip, and the events API returns IPv6 sources
whole."""

from __future__ import annotations

from datetime import datetime, timezone

from flask import Flask

from src.database import Database, Event
from src.web import EVENT_TYPES, create_app
from tests.test_web_blocks import no_auth_app

NEW_TYPES = ("NDP_SPOOF", "ROGUE_RA", "RA_FLOOD", "ROGUE_DHCPV6_SERVER")
LONG = "2606:4700:abcd:1234:5678:9abc:def0:1234"


def _app(db: Database) -> Flask:
    app = create_app(db)
    app.config["TESTING"] = True
    return app


def test_event_types_include_the_ipv6_ones() -> None:
    assert set(NEW_TYPES) <= set(EVENT_TYPES)
    assert len(EVENT_TYPES) == len(set(EVENT_TYPES))


def test_dashboard_has_colors_and_badges_for_the_new_types(in_memory_db: Database) -> None:
    html = _app(in_memory_db).test_client().get("/").get_data(as_text=True)
    for event_type in NEW_TYPES:
        assert f"  {event_type}: \"#" in html
        assert f".badge.{event_type} " in html


def test_dashboard_address_cells_wrap_with_an_escaped_tooltip(in_memory_db: Database) -> None:
    html = _app(in_memory_db).test_client().get("/").get_data(as_text=True)
    assert "overflow-wrap: anywhere" in html
    assert 'class="ip" title="${escapeAttr(ev.source_ip)}">${escapeHtml(ev.source_ip)}' in html
    assert 'class="ip" title="${escapeAttr(b.source_ip)}">${escapeHtml(b.source_ip)}' in html
    assert '.replace(/"/g, "&quot;")' in html


def test_blocks_page_address_cells_wrap_with_a_tooltip(in_memory_db: Database) -> None:
    page = no_auth_app(in_memory_db, bind_host="127.0.0.1").test_client().get("/blocks").get_data(as_text=True)
    assert "td.mono.ip { white-space: normal; overflow-wrap: anywhere;" in page
    assert "row.appendChild(ipCell(b.source_ip));" in page
    assert 'row.appendChild(el("td", b.source_ip, "mono"));' not in page


def test_events_api_returns_long_ipv6_sources_whole(in_memory_db: Database) -> None:
    in_memory_db.log_event(
        Event(event_type="ROGUE_RA", source_ip=LONG, details="d", timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc))
    )
    events = _app(in_memory_db).test_client().get("/api/events").get_json()
    assert [event["source_ip"] for event in events] == [LONG]
