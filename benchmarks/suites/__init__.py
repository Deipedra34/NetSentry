"""The benchmark modules. Importing this package registers every
benchmark with benchmarks/registry.py, in the order below."""

from benchmarks.suites import detectors, sniffer  # noqa: F401
