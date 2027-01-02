"""OS hints and their data file (src/assets/os_hints.py)."""

from __future__ import annotations

from pathlib import Path
from typing import Optional, Tuple

import pytest

from src.assets.os_hints import initial_ttl, load_signatures, os_hint

LINUX = ("mss", "sok", "ts", "nop", "ws")
WINDOWS = ("mss", "nop", "ws", "nop", "nop", "sok")
MACOS = ("mss", "nop", "ws", "nop", "nop", "ts", "sok", "eol")


def test_the_shipped_file_is_valid(caplog: pytest.LogCaptureFixture) -> None:
    assert [s.name for s in load_signatures()] == ["Linux or Android", "Windows", "macOS or iOS", "FreeBSD"]
    assert not caplog.records


@pytest.mark.parametrize("ttl, window, options, name, confidence", [
    (64, 64240, LINUX, "Linux or Android", "medium"),
    (61, 12345, LINUX, "Linux or Android", "low"),
    (128, 8192, WINDOWS, "Windows", "medium"),
    (127, 64240, WINDOWS, "Windows", "low"),
    (64, 65535, MACOS, "macOS or iOS", "medium"),
    (64, 65535, ("mss", "nop", "ws", "sok", "ts"), "FreeBSD", "medium"),
    (128, 64240, LINUX, None, None),
    (255, 4128, ("mss",), None, None),
    (64, 1024, (), None, None),
])
def test_hints(ttl: int, window: int, options: Tuple[str, ...], name: Optional[str], confidence: Optional[str]) -> None:
    hint = os_hint(load_signatures(), ttl, window, options)
    assert (hint.name, hint.confidence) == (name, confidence)


def test_the_raw_signature_is_always_kept() -> None:
    assert os_hint([], 120, 512, ("mss", "other")).raw == "ttl=128 window=512 options=mss,other"


def test_initial_ttl() -> None:
    assert [initial_ttl(ttl) for ttl in (0, 1, 64, 65, 128, 129, 255)] == [64, 64, 64, 128, 128, 255, 255]


def test_broken_entries_are_left_out(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    path = tmp_path / "os.yaml"
    path.write_text("""signatures:
  - {name: Mine, ttl: 255, options: "mss, ws"}
  - just text
  - {name: "", ttl: 64, options: mss}
  - {name: X, ttl: 63, options: mss}
  - {name: X, ttl: 64, options: magic}
  - {name: X, ttl: 64, options: mss, windows: [99999]}
  - {name: X, ttl: 64, options: mss, windows: 5}
""", encoding="utf-8")
    assert [(s.name, s.options) for s in load_signatures(path)] == [("Mine", ("mss", "ws"))]
    assert len(caplog.records) == 6


@pytest.mark.parametrize("text", ["", "signatures: 5", "other: []", "a: [", "- 1"])
def test_an_unreadable_file_means_no_hints(tmp_path: Path, text: str, caplog: pytest.LogCaptureFixture) -> None:
    path = tmp_path / "os.yaml"
    path.write_text(text, encoding="utf-8")
    assert load_signatures(path) == [] and load_signatures(tmp_path / "missing.yaml") == []
    assert len(caplog.records) == 2
