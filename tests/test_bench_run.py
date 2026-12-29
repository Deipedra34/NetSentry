"""Tests for `python -m benchmarks run`, the run context, the network
guard and the text report, with tiny fake benchmarks."""

from __future__ import annotations

import io
import json
import logging
import socket
from pathlib import Path
from typing import Iterator

import pytest

from benchmarks import cli, registry
from benchmarks.context import BenchContext, run_suite
from benchmarks.report import fmt, format_text
from benchmarks.safety import NetworkRefused, guard_network
from benchmarks.settings import make_settings


@pytest.fixture
def fake_suite(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(registry, "_BENCHMARKS", {})
    monkeypatch.setattr(registry, "_load_suites", lambda: None)

    @registry.register("demo", "count", "counts packets")
    def count(ctx: BenchContext) -> list:
        packets = ctx.traffic()
        timing = ctx.runner.measure(lambda state: len(packets))
        ctx.metric("demo.count.packets_per_second", "packets/s", "higher", timing.rates(len(packets)),
                   params={"profile": ctx.settings.profile})
        ctx.check("demo.count.saw_packets", timing.results[0] == len(packets), f"{len(packets)} packets")
        logging.getLogger("netsentry.engine").warning("ALERT [TEST] this must not reach the console")
        return []

    @registry.register("demo", "network", "tries the network")
    def network(ctx: BenchContext) -> list:
        socket.create_connection(("192.0.2.1", 80), timeout=0.1)
        return []

    yield


def test_run_writes_a_result_and_prints_a_table(fake_suite: None, tmp_path: Path,
                                                capsys: pytest.CaptureFixture) -> None:
    out = io.StringIO()
    code = cli.main(["run", "--quick", "--packets", "50", "--repetitions", "2", "--warmup", "0",
                     "--only", "demo.count", "--output-dir", str(tmp_path)], out=out)
    assert code == 0, out.getvalue()
    files = list(tmp_path.glob("netsentry-bench-quick-benign_mix-*.json"))
    assert len(files) == 1
    data = json.loads(files[0].read_text(encoding="utf-8"))
    assert data["settings"]["packets"] == 50 and data["settings"]["seed"] == 20261224
    assert [m["name"] for m in data["metrics"]] == ["demo.count.packets_per_second"]
    assert len(data["metrics"][0]["samples"]) == 2
    assert "only 2 timed repetition(s)" in data["notes"][0]
    text = out.getvalue()
    assert "demo.count.packets_per_second" in text and "[PASS] demo.count.saw_packets" in text
    assert "seed 20261224" in text and str(files[0]) in text
    assert "demo.count took " in text
    assert files[0].with_suffix(".txt").read_text(encoding="utf-8") in text
    assert "| `demo.count.packets_per_second` |" in files[0].with_suffix(".md").read_text(encoding="utf-8")
    assert "must not reach the console" not in capsys.readouterr().err


def test_a_benchmark_reaching_for_the_network_is_stopped(fake_suite: None, tmp_path: Path) -> None:
    settings = make_settings("quick", packets=20, repetitions=1, warmup=0, output_dir=tmp_path)
    result, path = run_suite(settings, io.StringIO())
    assert [e["benchmark"] for e in result.errors] == ["demo.network"]
    assert "NetworkRefused" in result.errors[0]["error"]
    assert result.metric("demo.count.packets_per_second") is not None
    assert cli.main(["run", "--quick", "--packets", "20", "--repetitions", "1", "--output-dir", str(tmp_path)],
                    out=io.StringIO()) == 1


def test_bad_options_exit_with_2(fake_suite: None) -> None:
    out = io.StringIO()
    assert cli.main(["run", "--packets", "1"], out=out) == 2
    assert "packets must be between" in out.getvalue()
    assert cli.main(["run", "--profile", "nope"], out=out) == 2
    assert cli.main(["run", "--only", "missing"], out=out) == 2
    with pytest.raises(SystemExit):
        cli.main(["run", "--quick", "--full"], out=out)


def test_without_an_output_dir_a_temporary_one_is_used(fake_suite: None) -> None:
    settings = make_settings("quick", packets=20, repetitions=1, warmup=0, only=("demo.count",))
    _, path = run_suite(settings, io.StringIO())
    try:
        assert path.parent.name.startswith("netsentry-bench-results-")
    finally:
        path.unlink()
        path.parent.rmdir()


def test_guard_allows_loopback_and_refuses_everything_else() -> None:
    with guard_network():
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        client = socket.create_connection(server.getsockname(), timeout=1)
        client.close()
        server.close()
        with pytest.raises(NetworkRefused):
            socket.socket(socket.AF_INET, socket.SOCK_STREAM).connect(("192.0.2.1", 80))
        with pytest.raises(NetworkRefused):
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("8.8.8.8", 53))
        with pytest.raises(NetworkRefused):
            socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        with pytest.raises(NetworkRefused):
            socket.socket(socket.AF_INET, socket.SOCK_STREAM).bind(("0.0.0.0", 0))  # nosec B104 - refused
    assert socket.socket.__name__ == "socket"


def test_number_formatting() -> None:
    assert fmt(123456.7) == "123,457"
    assert fmt(42.25) == "42.2"
    assert fmt(1.23456) == "1.235"
    assert fmt(0.000123456) == "0.000123"
    assert fmt(0) == "0.000"
    assert fmt(None) == "-"


def test_text_report_marks_noise_errors_and_failures() -> None:
    from benchmarks.results import Check, Result, make_metric

    result = Result(environment={"cpu_model": "Test CPU", "git_dirty": True}, settings={"seed": 1})
    result.add(make_metric("a.b.c", "us/packet", "lower", [1.0, 2.0, 1.0, 1.1, 1.0, 9.0]))
    result.checks.append(Check("memory.x", False, "grew"))
    result.errors.append({"benchmark": "a.b", "error": "boom"})
    text = format_text(result)
    assert "noisy" in text and "1 outlier" in text
    assert "[FAIL] memory.x: grew" in text and "[ERROR] a.b: boom" in text
    assert "(uncommitted changes)" in text and "Test CPU" in text


def test_scale_counts_can_be_overridden(fake_suite: None, tmp_path: Path) -> None:
    out = io.StringIO()
    code = cli.main(["run", "--quick", "--packets", "40", "--parse-packets", "20", "--insert-events", "30",
                     "--flood-packets", "1300", "--repetitions", "1", "--warmup", "0", "--only", "demo.count",
                     "--output-dir", str(tmp_path)], out=out)
    assert code == 0, out.getvalue()
    [path] = tmp_path.glob("*.json")
    settings = json.loads(path.read_text(encoding="utf-8"))["settings"]
    assert (settings["parse_packets"], settings["insert_events"], settings["flood_packets"]) == (20, 30, 1300)
    assert cli.main(["run", "--quick", "--flood-packets", "1", "--only", "demo.count"], io.StringIO()) == 2


def test_guard_lets_scapy_ask_the_linux_kernel_for_its_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list = []
    monkeypatch.setattr(socket, "AF_NETLINK", 16, raising=False)
    monkeypatch.setattr(socket, "NETLINK_ROUTE", 0, raising=False)
    monkeypatch.setattr(socket.socket, "__init__", lambda self, *args: opened.append(args[:3]))
    with guard_network():
        socket.socket(16, socket.SOCK_RAW, 0)
        # any other netlink protocol (packet logging, for one) stays refused
        with pytest.raises(NetworkRefused):
            socket.socket(16, socket.SOCK_RAW, 5)
    assert opened == [(16, socket.SOCK_RAW, 0)]
