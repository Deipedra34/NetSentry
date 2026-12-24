"""The benchmark modules. Importing this package registers every
benchmark with benchmarks/registry.py."""

from benchmarks.suites import database, detectors, latency, memory, outputs, pipeline, plugins, sniffer  # noqa: F401
