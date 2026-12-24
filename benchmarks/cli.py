"""The command line: ``python -m benchmarks <command>``.

None of the commands capture traffic, open raw sockets or touch the
firewall; see docs/performance-design.md.
"""

from __future__ import annotations

import argparse
import sys
from typing import IO, List, Optional

from benchmarks import registry


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m benchmarks",
        description="NetSentry's performance benchmarks on deterministic synthetic traffic. "
        "Nothing here captures or sends traffic.",
    )
    commands = parser.add_subparsers(dest="command", metavar="command")
    commands.required = True
    commands.add_parser("list", help="list the benchmarks").set_defaults(handler=_list)
    return parser


def _list(args: argparse.Namespace, out: IO[str]) -> int:
    benchmarks = registry.all_benchmarks()
    if not benchmarks:
        out.write("No benchmarks are registered.\n")
        return 0
    width = max(len(b.full_name) for b in benchmarks)
    for benchmark in benchmarks:
        out.write(f"{benchmark.full_name:<{width}}  {benchmark.description}\n")
    return 0


def main(argv: Optional[List[str]] = None, out: Optional[IO[str]] = None) -> int:
    """Runs one command; returns the process exit code."""
    args = build_parser().parse_args(argv)
    return int(args.handler(args, out or sys.stdout))
