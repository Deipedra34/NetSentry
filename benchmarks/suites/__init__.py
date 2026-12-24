"""The benchmark modules. Importing this package registers every
benchmark with benchmarks/registry.py."""

from benchmarks.suites import database, detectors, pipeline, sniffer  # noqa: F401
