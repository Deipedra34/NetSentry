"""Rendering tests for the dashboard's Live panel (src/templates/dashboard.html).

The project has no JavaScript test setup, so these work on the page the
server renders: static checks that the panel's script never turns event
text into HTML, attributes, URLs or CSS, and -- when a JavaScript engine
(node, or JavaScriptCore on macOS) is installed -- the panel's pure and
DOM-building functions run against hostile input on a minimal fake DOM.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess  # nosec B404 - runs a local JS engine on a file written here
from pathlib import Path
from typing import Optional

import pytest

from src.config import LiveStreamConfig
from src.database import Database
from src.web import LIVE_ROW_CAP, create_app

LIVE_SCRIPT_START = '<script id="live-stream-script">'
JSC = "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc"


def _page(db: Database, **settings: object) -> str:
    app = create_app(db, live_stream_config=LiveStreamConfig(**settings))  # type: ignore[arg-type]
    return app.test_client().get("/").get_data(as_text=True)


def _live_script(page: str) -> str:
    start = page.index(LIVE_SCRIPT_START) + len(LIVE_SCRIPT_START)
    return page[start:page.index("</script>", start)]


@pytest.fixture()
def page(in_memory_db: Database) -> str:
    return _page(in_memory_db)


@pytest.fixture()
def script(page: str) -> str:
    return _live_script(page)


# --- server-rendered page ---------------------------------------------------------


def test_the_live_panel_is_rendered(page: str) -> None:
    assert 'id="live-panel"' in page and 'id="live-panel" hidden' not in page
    assert 'id="live-body"' in page
    assert "No live events yet" in page
    for control in ("live-pause", "live-clear", "live-new-events", "live-filter-type", "live-filter-severity"):
        assert f'id="{control}"' in page
    # same columns as the events table, plus severity
    for column in ("Time", "Event Type", "Severity", "Source", "Details"):
        assert f">{column}</th>" in page


def test_the_panel_is_hidden_when_the_stream_is_disabled(in_memory_db: Database) -> None:
    page = _page(in_memory_db, enabled=False)
    assert 'id="live-panel" hidden' in page
    assert '"enabled": false' in _live_script(page)


def test_settings_and_lookup_tables_are_embedded_as_json(script: str) -> None:
    assert f'const LIVE = {{"enabled": true, "row_cap": {LIVE_ROW_CAP}}};' in script
    assert '"SYN_FLOOD": "critical"' in script
    assert 'const LIVE_SEVERITY_LEVELS = ["low", "medium", "high", "critical"];' in script


def test_severity_colors_come_from_the_existing_mapping(page: str) -> None:
    from src.webhooks.style import SEVERITY_STYLES

    for level, style in SEVERITY_STYLES.items():
        assert f".sev.sev-{level} {{ color: {style.color}; }}" in page


def test_filters_list_every_type_and_severity(page: str) -> None:
    from src.notifications import SEVERITY_LEVELS
    from src.web import EVENT_TYPES

    for event_type in EVENT_TYPES:
        assert f'<option value="{event_type}">' in page
    for level in SEVERITY_LEVELS:
        assert f'<option value="{level}">' in page


def test_the_page_opens_the_stream_without_tokens_in_the_url(script: str) -> None:
    assert '"/api/stream"' in script
    urls = set(re.findall(r'"(/[a-z/_?=.]*)', script))
    assert urls <= {"/api/stream", "/api/stream?last_event_id=", "/api/stream/status", "/login?next="}
    assert "token" not in script.lower()


def test_polling_stops_while_the_stream_is_healthy(page: str) -> None:
    assert "setInterval(periodicRefresh, REFRESH_MS);" in page
    assert "if (liveStreamHealthy || liveStreamIdle) {" in page
    assert "const LIVE_REFRESH_MS = 5000;" in page


# --- static safety checks on the panel's script -----------------------------------------


@pytest.mark.parametrize(
    "sink",
    [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "setAttribute(\"on",
        "setAttribute('on",
        ".style",
        "cssText",
        "srcdoc",
        "javascript:",
        "createContextualFragment",
        "DOMParser",
    ],
)
def test_the_live_script_has_no_html_or_code_sinks(script: str, sink: str) -> None:
    assert sink not in script


def test_the_live_panel_has_no_inline_handlers(page: str) -> None:
    start = page.index('id="live-panel"')
    panel = page[start:page.index("</section>", start)]
    assert not re.search(r"\son[a-z]+\s*=", panel)


def test_attributes_set_by_the_script_are_fixed_values(script: str) -> None:
    # the only setAttribute is the pause button's aria-pressed, from a constant
    calls = re.findall(r"setAttribute\(([^)]*)\)", script)
    assert calls == ['"aria-pressed", livePaused ? "true" : "false"']
    # no element gets an href, src, title or similar from the script
    for prop in (".href =", ".src =", ".title =", ".action =", ".id ="):
        assert prop not in script.replace("window.location.href =", "")


def test_the_only_navigation_is_to_the_login_page(script: str) -> None:
    assignments = re.findall(r"window\.location\.href = (.*);", script)
    assert assignments == ['"/login?next=" + encodeURIComponent(window.location.pathname)']


def test_class_names_come_from_fixed_sets(script: str) -> None:
    for line in script.splitlines():
        if "classList.add(" in line or "className =" in line:
            assert any(
                safe in line
                for safe in (
                    '"live-new"',
                    'className = "badge"',
                    "className = className",
                    '"sev-" + severity',
                    'className = "live-country"',
                    'className = "live-summary"',
                    '"live-status " + known',
                    "LIVE_EVENT_TYPES.has(ev.event_type)",
                )
            ), line


def test_event_text_goes_through_text_content(script: str) -> None:
    assert "td.textContent = text;" in script
    assert "badge.textContent = String(ev.event_type" in script
    assert "span.textContent = country;" in script


# --- the panel's functions, run in a real JavaScript engine -------------------------------


def _js_engine() -> Optional[str]:
    node = shutil.which("node")
    if node:
        return node
    return JSC if Path(JSC).exists() else None


FAKE_DOM = r"""
const out = typeof print === "function" ? print : console.log;
class FakeClassList {
  constructor(el) { this.el = el; }
  add(name) {
    const set = new Set(this.el.className.split(" ").filter(Boolean));
    set.add(name);
    this.el.className = [...set].join(" ");
  }
  remove(name) { this.el.className = this.el.className.split(" ").filter((n) => n && n !== name).join(" "); }
  contains(name) { return this.el.className.split(" ").includes(name); }
}
class FakeElement {
  constructor(tag) {
    this.tagName = tag;
    this.children = [];
    this.className = "";
    this._text = "";
    this.colSpan = 1;
    this.classList = new FakeClassList(this);
  }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); }
  appendChild(child) { this.children.push(child); return child; }
  set innerHTML(value) { throw new Error("innerHTML used"); }
  setAttribute(name, value) { throw new Error("setAttribute used: " + name); }
}
const document = { createElement: (tag) => new FakeElement(tag) };
"""


def _run_js(script: str, test_code: str, tmp_path: Path) -> str:
    engine = _js_engine()
    if engine is None:
        pytest.skip("no JavaScript engine (node or JavaScriptCore) installed")
    # the pure helpers and the row builders: everything before the DOM wiring
    functions = script[: script.index("// --- the panel")]
    path = tmp_path / "live_panel_test.js"
    path.write_text(FAKE_DOM + functions + "\n" + test_code, encoding="utf-8")
    result = subprocess.run(  # nosec B603 - fixed engine path, a file this test wrote
        [engine, str(path)], capture_output=True, text=True, timeout=60, check=False
    )
    assert result.returncode == 0, result.stderr + result.stdout
    return result.stdout


HOSTILE = [
    "<img src=x onerror=alert(1)>",
    "<script>alert(1)</script>",
    '" onmouseover="alert(1)',
    "javascript:alert(1)",
    "line\nbreak\r\n ",
    "constructor",
    "__proto__",
    "a" * 5000,
]


def test_rows_keep_hostile_text_as_text(script: str, tmp_path: Path) -> None:
    hostile = json.dumps(HOSTILE)
    output = _run_js(
        script,
        f"""
        const hostile = {hostile};
        for (const value of hostile) {{
          const ev = {{timestamp: value, event_type: value, source_ip: value,
                       details: value + " [GeoIP: " + value.slice(0, 50) + "]"}};
          const tr = liveEventRow(ev);
          const cells = tr.children;
          if (cells.length !== 5) throw new Error("expected 5 cells");
          const badge = cells[1].children[0];
          if (badge.textContent !== value) throw new Error("type not kept as text");
          if (badge.className !== "badge") throw new Error("class made from event text: " + badge.className);
          if (cells[2].className !== "sev sev-low") throw new Error("severity class: " + cells[2].className);
          if (!cells[3].textContent.startsWith(value)) throw new Error("source not kept as text");
          if (cells[4].textContent !== ev.details) throw new Error("details not kept as text");
        }}
        out("ROWS OK");
        """,
        tmp_path,
    )
    assert "ROWS OK" in output


def test_known_types_get_their_badge_and_severity(script: str, tmp_path: Path) -> None:
    output = _run_js(
        script,
        """
        const tr = liveEventRow({timestamp: "2026-12-01T12:00:00+00:00", event_type: "SYN_FLOOD",
                                 source_ip: "2001:db8::1", details: "flood [GeoIP: Berlin, Germany (DE)]"});
        out(tr.children[1].children[0].className);
        out(tr.children[2].className);
        out(tr.children[3].children[1].textContent);
        """,
        tmp_path,
    )
    assert output.split("\n")[:3] == ["badge SYN_FLOOD", "sev sev-critical", "Berlin, Germany (DE)"]


def test_summary_and_dropped_texts(script: str, tmp_path: Path) -> None:
    output = _run_js(
        script,
        """
        out(liveSummaryText({type: "summary", suppressed: 840,
                             by_type: {SYN_FLOOD: 240, PORT_SCAN: 600}, reason: "rate_limit"}));
        out(liveSummaryText({suppressed: 3, by_type: {"<b>x</b>": 3, constructor: 0}, reason: "__proto__"}));
        out(liveDroppedText({dropped: 1}));
        const row = liveNoticeRow(liveSummaryText({suppressed: 1, by_type: {"<i>": 1}}));
        out(row.className + "|" + row.children[0].colSpan + "|" + row.children[0].textContent);
        """,
        tmp_path,
    )
    lines = output.split("\n")
    assert lines[0].startswith("840 events suppressed in the last second: port scan 600, SYN flood 240")
    assert lines[1].startswith("3 events suppressed in the last second: <b>x</b> 3")
    assert lines[2].startswith("1 event skipped because this page fell behind")
    assert lines[3].startswith("live-summary|5|1 event suppressed in the last second: <i> 1")


def test_filters_match_type_and_minimum_severity(script: str, tmp_path: Path) -> None:
    output = _run_js(
        script,
        """
        out([
          liveMatches("PORT_SCAN", "", ""),
          liveMatches("PORT_SCAN", "SYN_FLOOD", ""),
          liveMatches("SYN_FLOOD", "", "high"),
          liveMatches("PORT_SCAN", "", "high"),
          liveMatches("ARP_SPOOF", "ARP_SPOOF", "high"),
          liveMatches("constructor", "", "medium"),
        ].join(","));
        """,
        tmp_path,
    )
    assert output.strip() == "true,false,true,false,true,false"


def test_country_and_lookups_ignore_prototype_keys(script: str, tmp_path: Path) -> None:
    output = _run_js(
        script,
        """
        out([liveCountry("no geoip here"), liveCountry("x [GeoIP: AS15169 Google LLC]"),
             liveSeverity("toString"), liveTypeLabel("hasOwnProperty"), liveCount("12abc"), liveCount(-4)].join("|"));
        """,
        tmp_path,
    )
    assert output.strip() == "|AS15169 Google LLC|low|hasOwnProperty|0|0"
