"""The command line: ``python -m benchmarks <command>``.

None of the commands capture traffic, open raw sockets or touch the
firewall; see docs/performance-design.md.
"""

from __future__ import annotations

import argparse
import sys
from typing import IO, List, Optional

from benchmarks import registry
from benchmarks.settings import SCALES, RunSettings, SettingsError, make_settings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m benchmarks",
        description="NetSentry's performance benchmarks on deterministic synthetic traffic. "
        "Nothing here captures or sends traffic.",
    )
    commands = parser.add_subparsers(dest="command", metavar="command")
    commands.required = True
    commands.add_parser("list", help="list the benchmarks").set_defaults(handler=_list)
    run = commands.add_parser("run", help="run benchmarks and write a result file")
    add_run_options(run)
    run.set_defaults(handler=_run)
    prof = commands.add_parser("profile", help="profile one target with cProfile (.pstats and a text summary)")
    add_run_options(prof)
    prof.add_argument("--target", default="pipeline", choices=sorted(_targets()),
                      help="what to profile (default pipeline)")
    prof.add_argument("--top", type=int, default=25, help="functions listed per table (default 25)")
    prof.set_defaults(handler=_profile)
    report = commands.add_parser("report", help="print a result file as a text or Markdown table")
    report.add_argument("result", help="a result JSON file written by run")
    report.add_argument("--format", choices=("text", "markdown"), default="text", help="default text")
    report.add_argument("--output", help="also write the report to this file")
    report.set_defaults(handler=_report)
    comp = commands.add_parser("compare", help="compare two result files of the same settings")
    comp.add_argument("base", help="result A (the baseline)")
    comp.add_argument("head", help="result B (the change)")
    comp.add_argument("--tolerance", type=float, default=0.10,
                      help="relative median change still counted as unchanged (default 0.10)")
    comp.add_argument("--fail-on-regression", action="store_true",
                      help="exit 1 if a metric regressed with neither side noisy")
    comp.add_argument("--format", choices=("text", "markdown"), default="text", help="default text")
    comp.add_argument("--output", help="also write the comparison to this file")
    comp.set_defaults(handler=_compare)
    return parser


def _targets() -> List[str]:
    from benchmarks.profiling import TARGETS

    return list(TARGETS)


def add_run_options(parser: argparse.ArgumentParser) -> None:
    """The options run and profile share."""
    scale = parser.add_mutually_exclusive_group()
    scale.add_argument("--quick", dest="scale", action="store_const", const="quick",
                       help=f"short smoke run ({SCALES['quick'].packets} packets; under a minute)")
    scale.add_argument("--full", dest="scale", action="store_const", const="full",
                       help=f"large counts ({SCALES['full'].packets} packets, 1M database rows)")
    parser.set_defaults(scale="default")
    parser.add_argument("--profile", help="traffic profile for the pipeline, memory and latency benchmarks "
                        "(default benign_mix)")
    parser.add_argument("--seed", type=int, help="random seed (default fixed, printed in every result)")
    parser.add_argument("--packets", type=int, help="packets per profile (overrides the scale)")
    parser.add_argument("--hosts", type=int, help="distinct hosts (overrides the scale)")
    parser.add_argument("--parse-packets", type=int, help="frames per profile for the parser (overrides the scale)")
    parser.add_argument("--insert-events", type=int, help="events for the database insert benchmark "
                        "(overrides the scale)")
    parser.add_argument("--flood-packets", type=int, help="spoofed packets for the bounded-memory check "
                        "(overrides the scale)")
    parser.add_argument("--repetitions", type=int, help="timed repetitions per metric (default 5)")
    parser.add_argument("--warmup", type=int, help="discarded warmup repetitions (default 1)")
    parser.add_argument("--noisy-threshold", type=float, help="coefficient of variation above which a "
                        "metric is flagged noisy (default 0.10)")
    parser.add_argument("--event-share", type=float, help="share of attack packets (default 0.005)")
    parser.add_argument("--only", action="append", default=[], metavar="NAME",
                        help="run only this benchmark or group (repeatable; see `list`)")
    parser.add_argument("--output-dir", help="where to write the result (default: a new temporary directory)")
    parser.add_argument("--pcap", help="also replay this classic PCAP file through the parser (only read)")


def settings_from(args: argparse.Namespace) -> RunSettings:
    from benchmarks.traffic import PROFILES

    if args.profile is not None and args.profile not in PROFILES:
        raise SettingsError(f"unknown profile {args.profile!r}: use one of {', '.join(PROFILES)}")
    return make_settings(
        args.scale, profile=args.profile, seed=args.seed, packets=args.packets, hosts=args.hosts,
        parse_packets=args.parse_packets, insert_events=args.insert_events, flood_packets=args.flood_packets,
        repetitions=args.repetitions, warmup=args.warmup, noisy_threshold=args.noisy_threshold,
        event_share=args.event_share, only=tuple(args.only), output_dir=args.output_dir, pcap=args.pcap,
    )


def _run(args: argparse.Namespace, out: IO[str]) -> int:
    from benchmarks.context import run_suite
    from benchmarks.report import format_markdown, format_text

    try:
        settings = settings_from(args)
        registry.select(settings.only)
    except (SettingsError, ValueError) as exc:
        out.write(f"error: {exc}\n")
        return 2
    result, path = run_suite(settings, out)
    text = format_text(result)
    out.write("\n" + text)
    # the same report next to the result, as text and as Markdown
    path.with_suffix(".txt").write_text(text, encoding="utf-8")
    path.with_suffix(".md").write_text(format_markdown(result), encoding="utf-8")
    out.write(f"\nResult written to {path} (reports: .txt and .md beside it)\n")
    return 1 if result.errors or result.failed_checks else 0


def _profile(args: argparse.Namespace, out: IO[str]) -> int:
    from benchmarks.profiling import profile

    try:
        settings = settings_from(args)
    except SettingsError as exc:
        out.write(f"error: {exc}\n")
        return 2
    if args.top < 1:
        out.write("error: --top must be at least 1\n")
        return 2
    paths = profile(settings, args.target, out, top=args.top)
    out.write(paths["text"].read_text(encoding="utf-8"))
    out.write(f"\nProfile written to {paths['pstats']}\nSummary written to {paths['text']}\n")
    return 0


def _report(args: argparse.Namespace, out: IO[str]) -> int:
    from pathlib import Path

    from benchmarks.report import format_markdown, format_text
    from benchmarks.results import ResultError, read_result

    try:
        result = read_result(Path(args.result))
    except ResultError as exc:
        out.write(f"error: {exc}\n")
        return 2
    text = format_markdown(result) if args.format == "markdown" else format_text(result)
    out.write(text)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    return 0


def _compare(args: argparse.Namespace, out: IO[str]) -> int:
    from pathlib import Path

    from benchmarks import compare
    from benchmarks.results import ResultError, read_result

    if not 0 <= args.tolerance < 10:
        out.write("error: --tolerance must be from 0 to 10 (a fraction: 0.10 is 10%)\n")
        return 2
    try:
        comparison = compare.compare(read_result(Path(args.base)), read_result(Path(args.head)), args.tolerance)
    except (ResultError, compare.NotComparable) as exc:
        out.write(f"error: {exc}\n")
        return 2
    formatter = compare.format_markdown if args.format == "markdown" else compare.format_text
    text = formatter(comparison, args.tolerance)
    out.write(text)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    if args.fail_on_regression and comparison.failing:
        out.write(f"{len(comparison.failing)} metric(s) regressed beyond the tolerance\n")
        return 1
    return 0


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
