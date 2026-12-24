"""Configuration shared by the benchmark modules: NetSentry's defaults,
with every file it would read or write moved into the run's scratch
directory and every output that could reach the outside left off."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import List

from benchmarks.context import BenchContext
from benchmarks.traffic import BLOCKED_JA3, TrafficGenerator
from src import ml_features
from src.config import Config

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
