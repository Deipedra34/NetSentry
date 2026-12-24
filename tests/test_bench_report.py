"""The report command prints a result file as text or Markdown."""

from __future__ import annotations

import io
from pathlib import Path

from benchmarks import cli
from benchmarks.report import format_markdown
from benchmarks.results import Check, Result, make_metric, write_result


def result() -> Result:
    made = Result(environment={"cpu_model": "Test CPU", "netsentry_version": "9.9.9"},
                  settings={"seed": 3, "profile": "benign_mix"})
    made.add(make_metric("pipeline.engine.benign_mix.packets_per_second", "packets/s", "higher",
                         [1000.0, 1010.0, 990.0, 1005.0, 995.0]))
    made.checks.append(Check("memory.x", True, "a | b"))
    made.notes.append("first line\nsecond line")
    return made


def test_markdown_has_a_table_and_escapes_cells() -> None:
    text = format_markdown(result())
    assert "| metric | unit | median | p95 | cv % | flags |" in text
    assert "| `pipeline.engine.benign_mix.packets_per_second` | packets/s | 1,000 |" in text
    assert "- [PASS] memory.x: a \\| b" in text
    assert "- note: first line second line" in text and "Test CPU" in text


def test_report_command_text_markdown_and_output(tmp_path: Path) -> None:
    path = write_result(result(), tmp_path / "r.json")
    out = io.StringIO()
    assert cli.main(["report", str(path)], out) == 0
    assert "pipeline.engine.benign_mix.packets_per_second  packets/s" in out.getvalue()
    out = io.StringIO()
    assert cli.main(["report", str(path), "--format", "markdown", "--output", str(tmp_path / "r.md")], out) == 0
    assert (tmp_path / "r.md").read_text(encoding="utf-8") == out.getvalue()


def test_report_refuses_a_file_that_is_not_a_result(tmp_path: Path) -> None:
    (tmp_path / "bad.json").write_text("[1, 2]", encoding="utf-8")
    for path in (tmp_path / "bad.json", tmp_path / "missing.json"):
        out = io.StringIO()
        assert cli.main(["report", str(path)], out) == 2
        assert out.getvalue().startswith("error:")
