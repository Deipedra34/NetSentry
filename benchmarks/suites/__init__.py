"""The benchmark modules. Importing this package registers every
benchmark with benchmarks/registry.py."""

from benchmarks.suites import (  # noqa: F401
    assets,
    database,
    detectors,
    incidents,
    latency,
    memory,
    outputs,
    pipeline,
    plugins,
    sniffer,
)
