"""The benchmark package's skeleton: it stays out of the normal test run
and out of the application, and its CLI lists what's registered."""

from __future__ import annotations

import configparser
import io
import subprocess
import sys
from pathlib import Path

import pytest

from benchmarks import DEFAULT_SEED, cli, registry

ROOT = Path(__file__).resolve().parent.parent


def test_pytest_only_collects_the_tests_folder() -> None:
    parser = configparser.ConfigParser()
    parser.read(ROOT / "pytest.ini")
    assert parser["pytest"]["testpaths"].split() == ["tests"]
    assert parser["pytest"]["python_files"] == "test_*.py"
    assert not list((ROOT / "benchmarks").rglob("test_*.py"))


def test_the_application_never_imports_the_benchmarks() -> None:
    sources = [*(ROOT / "src").rglob("*.py"), ROOT / "main.py", ROOT / "desktop_app.py"]
    offenders = [
        path.relative_to(ROOT).as_posix()
        for path in sources
        if any(marker in path.read_text(encoding="utf-8") for marker in ("import benchmarks", "from benchmarks"))
    ]
    assert offenders == []


def test_the_docker_image_leaves_the_benchmarks_out() -> None:
    lines = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert "benchmarks/" in lines


def test_the_default_seed_is_fixed() -> None:
    assert DEFAULT_SEED == 20261224


def test_list_prints_every_registered_benchmark() -> None:
    out = io.StringIO()
    assert cli.main(["list"], out=out) == 0
    names = [b.full_name for b in registry.all_benchmarks()]
    for name in names:
        assert name in out.getvalue()
    if not names:
        assert "No benchmarks are registered" in out.getvalue()


def test_a_command_is_required() -> None:
    with pytest.raises(SystemExit):
        cli.main([], out=io.StringIO())


def test_registering_a_name_twice_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(registry, "_BENCHMARKS", {})
    monkeypatch.setattr(registry, "_load_suites", lambda: None)
    registry.register("group", "one", "first")(lambda ctx: [])
    with pytest.raises(ValueError, match="registered twice"):
        registry.register("group", "one", "again")(lambda ctx: [])


def test_select_by_group_and_full_name(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(registry, "_BENCHMARKS", {})
    monkeypatch.setattr(registry, "_load_suites", lambda: None)
    for group, name in [("a", "x"), ("a", "y"), ("b", "z")]:
        registry.register(group, name, "")(lambda ctx: [])
    assert [b.full_name for b in registry.select([])] == ["a.x", "a.y", "b.z"]
    assert [b.full_name for b in registry.select(["a"])] == ["a.x", "a.y"]
    assert [b.full_name for b in registry.select(["b.z", "a.x"])] == ["a.x", "b.z"]
    with pytest.raises(ValueError, match="unknown benchmark"):
        registry.select(["nope"])


def test_python_dash_m_benchmarks_runs_without_scapy() -> None:
    code = (
        "import sys, runpy; sys.argv = ['benchmarks', 'list'];"
        "\ntry:\n    runpy.run_module('benchmarks', run_name='__main__')\nexcept SystemExit as exc:\n"
        "    assert exc.code == 0, exc.code\nassert 'scapy' not in sys.modules"
    )
    result = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
