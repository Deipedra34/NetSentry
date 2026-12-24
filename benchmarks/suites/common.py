"""Configuration shared by the benchmark modules: NetSentry's defaults,
with every file it would read or write moved into the run's scratch
directory and every output that could reach the outside left off."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any, List, Optional, Sequence

from benchmarks.context import BenchContext
from benchmarks.traffic import BLOCKED_JA3, TrafficGenerator
from src import ml_features
from src.config import Config
from src.siem.dispatcher import SiemForwarder
from src.siem.transports import Transport

ML_MODEL_FILE = "ml_model.joblib"
JA3_BLOCKLIST_FILE = "ja3_blocklist.txt"


def bench_config(ctx: BenchContext, with_ml_model: bool = False) -> Config:
    """Config() defaults (what a fresh install runs), except:

    - the JA3 blocklist is a scratch file listing the benchmark's blocked
      fingerprints, so the TLS check has something to match;
    - the database lives in the scratch directory;
    - with_ml_model: a tiny synthetic model is trained into the scratch
      directory and ml_anomaly is enabled (it is off by default);
    - notifications, threat intelligence, PCAP export, auto-block, GeoIP,
      SIEM and reports stay at their defaults, which are all off.
    """
    config = copy.deepcopy(Config())
    blocklist = ctx.scratch / JA3_BLOCKLIST_FILE
    if not blocklist.exists():
        blocklist.write_text("\n".join(BLOCKED_JA3) + "\n", encoding="utf-8")
    config.tls_anomaly.ja3_blocklist_path = str(blocklist)
    config.database.path = str(ctx.scratch / "netsentry-bench.db")
    if with_ml_model:
        config.ml_anomaly.enabled = True
        config.ml_anomaly.model_path = str(tiny_ml_model(ctx.scratch, ctx.settings.seed))
    for name in ("notifications", "threat_intel", "pcap_export", "auto_block", "geoip", "siem", "reports"):
        assert_off(config, name)
    return config


def assert_off(config: Config, section: str) -> None:
    """Refuses to benchmark with an output that reaches the outside world."""
    settings = getattr(config, section)
    enabled = getattr(settings, "enabled", False)
    if section == "notifications":
        enabled = any(getattr(getattr(settings, channel), "enabled", False)
                      for channel in ("discord", "telegram", "email", "slack", "teams"))
    if enabled:
        raise RuntimeError(f"{section} is enabled in the benchmark configuration; it must stay off")


def training_vectors(seed: int, count: int = 30_000) -> List[List[float]]:
    """Feature vectors (src/ml_features.py) of synthetic benign traffic."""
    windows = ml_features.SourceIPFeatureWindows(10.0)
    vectors = []
    for _, packet in TrafficGenerator(seed, hosts=60, rate=200.0).stream("benign_mix", count):
        vector = windows.add_packet(packet)
        if vector is not None:
            vectors.append(vector)
    return vectors


def tiny_ml_model(directory: Path, seed: int) -> Path:
    """Trains a small Isolation Forest on synthetic benign traffic and
    saves it the way scripts/train_ml_model.py does. Deterministic for a
    seed. The model is only good enough to exercise the scoring path."""
    path = directory / ML_MODEL_FILE
    if path.exists():
        return path
    import joblib
    from sklearn.ensemble import IsolationForest

    vectors = training_vectors(seed)
    model = IsolationForest(n_estimators=25, contamination=0.05, random_state=seed % (2**32))
    model.fit(vectors)
    columns = list(zip(*vectors, strict=True))
    mean = [sum(column) / len(column) for column in columns]
    std = [(sum((v - m) ** 2 for v in column) / len(column)) ** 0.5 for column, m in zip(columns, mean, strict=True)]
    joblib.dump({"algorithm": "isolation_forest", "model": model, "feature_names": list(ml_features.FEATURE_NAMES),
                 "feature_mean": mean, "feature_std": std}, path)
    return path


class MemoryTransport(Transport):
    """A SIEM transport that keeps what it is sent in memory (counts and
    bytes only, so a long run doesn't hold every message)."""

    kind = "memory"

    def __init__(self) -> None:
        super().__init__("memory", 0)
        self.messages = 0
        self.bytes = 0

    def connect(self) -> None:
        self._sock = self

    def send(self, payload: bytes) -> None:
        self.messages += 1
        self.bytes += len(payload)

    def close(self) -> None:
        self._sock = None


class StubBlocker:
    """Stands in for src/auto_block.py's AutoBlocker in the pipeline: the
    engine calls it the same way, and it only counts. The firewall code is
    never imported, let alone run."""

    def __init__(self) -> None:
        self.expiry_checks = 0
        self.offered = 0

    def maybe_check_expired(self, now: Optional[float] = None) -> None:
        self.expiry_checks += 1

    def maybe_block(self, event: Any) -> None:
        self.offered += 1


def with_memory_siem(config: Config, formats: Sequence[str] = ("json",)) -> Config:
    """config with SIEM forwarding on, one destination per format, all of
    them meant for MemoryTransport (see siem_forwarder)."""
    config.siem.enabled = True
    config.siem.hostname = "bench-sensor"
    config.siem.destinations = [
        {"name": f"memory-{fmt}", "format": fmt, "transport": "udp", "host": "127.0.0.1", "port": 5514,
         "min_severity": "low"}
        for fmt in formats
    ]
    return config


def siem_forwarder(config: Config, transports: List[MemoryTransport]) -> SiemForwarder:
    """A SiemForwarder whose destinations all send to new MemoryTransports
    (appended to transports), with no sender threads: drain() delivers."""

    def factory(destination: Any) -> Transport:
        transport = MemoryTransport()
        transports.append(transport)
        return transport

    return SiemForwarder(config, transport_factory=factory, start=False)


def drain(forwarder: SiemForwarder) -> int:
    """Delivers every queued SIEM record, as the sender threads would."""
    delivered = 0
    for destination in forwarder.destinations:
        sender = destination.sender
        while sender is not None and sender.step():
            delivered += 1
    return delivered
