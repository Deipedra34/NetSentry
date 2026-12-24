"""The sniffer parsing benchmark runs end to end on tiny counts (this
checks that it works, not how fast it is)."""

from __future__ import annotations

import io
from pathlib import Path

from benchmarks import frames
from benchmarks.context import run_suite
from benchmarks.pcap import write_pcap
from benchmarks.settings import make_settings
from benchmarks.traffic import generate


def test_parse_benchmark_measures_every_profile(tmp_path: Path) -> None:
    capture = tmp_path / "sample.pcap"
    write_pcap(capture, ((p.timestamp, frames.encode(p)) for p in generate("benign_mix", 30)))
    settings = make_settings("quick", packets=30, hosts=20, repetitions=1, warmup=0, only=("sniffer",),
                             output_dir=tmp_path, pcap=capture)
    result, _ = run_suite(settings, io.StringIO())
    assert result.errors == []
    names = {m.name for m in result.metrics}
    for label in ("benign_mix", "ipv6_mix", "dns_heavy", "tls_heavy", "pcap"):
        assert f"sniffer.parse.{label}.packets_per_second" in names
        assert f"sniffer.parse.{label}.us_per_packet" in names
    pcap_metric = result.metric("sniffer.parse.pcap.packets_per_second")
    assert pcap_metric is not None and pcap_metric.params == {"pcap": "sample.pcap", "packets": 30}
    assert result.settings["pcap"] == "sample.pcap"
