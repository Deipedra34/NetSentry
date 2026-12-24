"""The profile command writes a .pstats file and a text summary for each
target, on tiny counts."""

from __future__ import annotations

import io
import pstats
from pathlib import Path

import pytest

from benchmarks import cli
from benchmarks.profiling import TARGETS, profile
from benchmarks.settings import make_settings


@pytest.mark.parametrize("target", sorted(TARGETS))
def test_every_target_writes_both_files(tmp_path: Path, target: str) -> None:
    settings = make_settings("quick", packets=40, hosts=8, output_dir=tmp_path)
    paths = profile(settings, target, io.StringIO(), top=5)
    assert paths["pstats"].suffix == ".pstats" and paths["text"].suffix == ".txt"
    assert pstats.Stats(str(paths["pstats"])).total_calls > 0  # type: ignore[attr-defined]
    text = paths["text"].read_text(encoding="utf-8")
    assert f"target {target}" in text and "seed 20261224" in text
    assert "=== top 5 by cumulative time" in text and "=== top 5 by own time" in text


def test_profile_command(tmp_path: Path) -> None:
    out = io.StringIO()
    code = cli.main(["profile", "--quick", "--packets", "30", "--hosts", "5", "--target", "detectors",
                     "--top", "3", "--output-dir", str(tmp_path)], out)
    assert code == 0
    assert "Profile written to" in out.getvalue() and len(list(tmp_path.glob("*.pstats"))) == 1


@pytest.mark.parametrize("argv", [["--top", "0"], ["--profile", "nope"]])
def test_profile_rejects_bad_options(tmp_path: Path, argv: list) -> None:
    out = io.StringIO()
    assert cli.main(["profile", "--quick", "--output-dir", str(tmp_path), *argv], out) == 2
    assert out.getvalue().startswith("error:")
    assert not list(tmp_path.iterdir())
