"""Tests for the environment capture (benchmarks/environment.py): every
value is reported or None, and nothing missing ever raises."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import pytest

from benchmarks import environment


def nothing(argv: list) -> Optional[str]:
    return None


def test_capture_on_this_machine() -> None:
    record = environment.capture()
    assert record["python_version"]
    assert record["netsentry_version"]
    assert isinstance(record["cpu_count"], int)
    assert record["date"].endswith("+00:00")
    assert set(environment.COMPARABLE_KEYS) <= set(record)


def test_capture_never_crashes_when_everything_is_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: object) -> None:
        raise OSError("not available")

    monkeypatch.setattr(environment.platform, "processor", lambda: "")
    monkeypatch.setattr(environment.platform, "release", boom)
    monkeypatch.setattr(environment.os, "cpu_count", boom)
    monkeypatch.setattr(environment, "memory_bytes", boom)
    record = environment.capture(run=nothing, now=datetime(2026, 12, 24, tzinfo=timezone.utc))
    assert record["git_commit"] is None and record["git_dirty"] is None
    assert record["os_release"] is None and record["cpu_count"] is None
    assert record["memory_bytes"] is None
    assert record["date"] == "2026-12-24T00:00:00+00:00"


def test_cpu_model_per_platform(tmp_path: Path) -> None:
    assert environment.cpu_model(lambda argv: "Apple M4", system="Darwin") == "Apple M4"
    cpuinfo = tmp_path / "cpuinfo"
    cpuinfo.write_text("processor\t: 0\nmodel name\t: Example CPU @ 3.00GHz\n", encoding="utf-8")
    assert environment.cpu_model(nothing, system="Linux", cpuinfo=cpuinfo) == "Example CPU @ 3.00GHz"


def test_cpu_model_on_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROCESSOR_IDENTIFIER", "Intel64 Family 6")
    assert environment.cpu_model(nothing, system="Windows") == "Intel64 Family 6"


def test_memory_on_macos() -> None:
    assert environment.memory_bytes(lambda argv: "17179869184", system="Darwin") == 17179869184
    assert environment.memory_bytes(lambda argv: "garbage", system="Darwin") is None


def test_git_values() -> None:
    assert environment.git_commit(lambda argv: "abc123") == "abc123"
    assert environment.git_dirty(lambda argv: "") is False
    assert environment.git_dirty(lambda argv: " M src/engine.py") is True
    assert environment.git_dirty(nothing) is None


def test_run_command_handles_missing_and_failing_programs() -> None:
    assert environment.run_command(["definitely-not-a-real-program-xyz"]) is None
    assert environment.run_command(["git", "definitely-not-a-subcommand"]) is None
