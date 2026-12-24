"""NetSentry's performance benchmark suite.

Run it with ``python -m benchmarks`` (see ``python -m benchmarks --help``
and docs/performance-design.md). It measures packet parsing, every
detector, the full engine pipeline, the database, memory, latency, the
plugin host and the outputs on deterministic synthetic traffic.

This package is development tooling: nothing in src/ imports it, the
normal pytest run doesn't collect it, and the Docker image doesn't ship
it. It never captures, sends or sniffs traffic.
"""

from __future__ import annotations

# the seed every run uses unless --seed says otherwise; printed in every
# result so a run can be repeated exactly
DEFAULT_SEED = 20261224
