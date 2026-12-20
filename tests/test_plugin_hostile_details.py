"""Regression test: plugin event details with newlines, SSE-like lines,
CEF-like extension text and HTML can't break the live stream, SIEM output,
Slack or Teams messages, or the dashboard."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.config import Config
from src.database import Database
from src.engine import DetectionEngine
from src.live_stream.serializer import event_payload, frame
from src.notifications import NotificationDispatcher
from src.siem.cef import format_cef
from src.siem.formatting import FormatSettings
from src.siem.json_format import format_json
from src.siem.normalize import normalize_event
from src.siem.rfc5424 import format_rfc5424
from src.web import create_app
from src.webhooks.slack import build_slack_message
from src.webhooks.teams import build_teams_message
from tests.plugin_helpers import make_host, packet, plugin_dir, write_plugin

__all__ = ["plugin_dir"]

HOSTILE = (
    "first line\n\nevent: auth\ndata: {\"reason\": \"forged\"}\nid: 999999\nretry: 1\n\n"
    "cs1Label=forged cs1=evil act=blocked|CEF:0|Fake|Vendor|1|x|y|10|\r\n"
    "<script>alert(1)</script><img src=x onerror=alert(2)> <!channel> [click](https://evil.example) "
    "\u202egnp.exe\x1b[2J\x00"
)


@pytest.fixture
def event(plugin_dir: Path, tmp_path: Path):
    write_plugin(plugin_dir, "abc", f"""
        def process_packet(self, packet):
            return [PluginEvent("hit", "203.0.113.5", {HOSTILE!r})]
    """)
    host = make_host(plugin_dir, [{"name": "abc", "treat_as_critical": True}])
    host.load()
    database = Database(tmp_path / "events.db")
    DetectionEngine(database, [], plugin_host=host).handle_packet(packet())
    [stored] = database.get_events(10)
    yield stored, database
    database.close()


def test_details_are_one_line_before_anything_sees_them(event) -> None:
    stored, _ = event
    for bad in ("\n", "\r", "\x00", "\x1b", "\u202e"):
        assert bad not in stored.details
    assert "<script>" in stored.details  # kept as text for the consumers to escape


def test_the_live_stream_frame_stays_one_event(event) -> None:
    stored, _ = event
    text = frame("event", event_payload(stored, None), stored.id)
    lines = text.split("\n")
    assert text.endswith("\n\n") and text.count("\n\n") == 1
    assert [line.split(":", 1)[0] for line in lines if line] == ["id", "event", "data"]
    assert lines[1] == "event: event"
    assert json.loads(lines[2][len("data: "):])["details"] == stored.details


@pytest.mark.parametrize("formatter", [format_rfc5424, format_cef, format_json])
def test_siem_messages_stay_one_message(event, formatter) -> None:
    stored, _ = event
    line = formatter(normalize_event(stored), FormatSettings()).decode("utf-8")
    assert "\n" not in line and "\r" not in line


def test_cef_escapes_extension_lookalikes(event) -> None:
    stored, _ = event
    line = format_cef(normalize_event(stored), FormatSettings()).decode("utf-8")
    assert " cs1=evil" not in line and "cs1\\=evil" in line
    # the header has exactly the 7 pipes of CEF:0|vendor|product|version|class|name|severity|
    header = line.split(" msg=")[0] if " msg=" in line else line
    assert header.count("|") - header.count("\\|") == 7


def test_json_output_round_trips_the_text(event) -> None:
    stored, _ = event
    record = json.loads(format_json(normalize_event(stored), FormatSettings()))
    assert stored.details in record.values()


def test_slack_and_teams_messages_escape_markup(event) -> None:
    stored, _ = event
    alert = NotificationDispatcher(Config(), background=False).alert_for(stored)
    slack = json.dumps(build_slack_message(alert))
    assert "<!channel>" not in slack and "<script>" not in slack
    assert "&lt;!channel&gt;" in slack
    teams = json.dumps(build_teams_message(alert))
    assert "<script>" not in teams and "[click](https://evil.example)" not in teams


def test_the_dashboard_gets_the_text_as_json_data(event) -> None:
    stored, database = event
    client = create_app(database).test_client()
    response = client.get("/api/events")
    assert response.is_json
    assert response.get_json()[0]["details"] == stored.details
    page = client.get("/").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in page
