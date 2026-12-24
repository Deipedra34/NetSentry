"""Human-readable reports of a result: a plain text table and a Markdown
table. Rounding happens here only; result files keep full precision."""

from __future__ import annotations

from typing import List, Optional

from benchmarks.results import Result


def fmt(value: Optional[float]) -> str:
    """A number rounded for reading: thousands separators for big values,
    a few significant digits for small ones."""
    if value is None:
        return "-"
    magnitude = abs(value)
    if magnitude >= 1000:
        return f"{value:,.0f}"
    if magnitude >= 10:
        return f"{value:.1f}"
    if magnitude >= 0.1 or magnitude == 0:
        return f"{value:.3f}"
    return f"{value:.3g}"


def _flags(noisy: bool, outliers: int) -> str:
    flags = []
    if noisy:
        flags.append("noisy")
    if outliers:
        flags.append(f"{outliers} outlier{'s' if outliers != 1 else ''}")
    return ", ".join(flags)


def rows(result: Result) -> List[List[str]]:
    """[metric, unit, median, p95, cv %, flags] for every metric."""
    table = []
    for metric in result.metrics:
        stats = metric.summary
        cv = "-" if stats.cv is None else f"{stats.cv * 100:.1f}"
        table.append([metric.name, metric.unit, fmt(stats.median), fmt(stats.p95), cv,
                      _flags(stats.noisy, len(stats.outliers))])
    return table


HEADER = ["metric", "unit", "median", "p95", "cv %", "flags"]


def header_lines(result: Result) -> List[str]:
    env, settings = result.environment, result.settings
    return [
        f"NetSentry {env.get('netsentry_version')} at {env.get('git_commit') or 'unknown commit'}"
        + (" (uncommitted changes)" if env.get("git_dirty") else ""),
        f"{env.get('cpu_model') or 'unknown CPU'}, {env.get('cpu_count') or '?'} logical cores, "
        f"{env.get('os_version') or env.get('os') or 'unknown OS'}, "
        f"{env.get('python_implementation') or 'Python'} {env.get('python_version') or '?'}",
        f"scale {settings.get('scale')}, profile {settings.get('profile')}, seed {settings.get('seed')}, "
        f"{settings.get('packets')} packets, {settings.get('hosts')} hosts, "
        f"{settings.get('repetitions')} repetitions after {settings.get('warmup')} warmup, {env.get('date')}",
    ]


def _footer(result: Result) -> List[str]:
    lines = []
    for check in result.checks:
        lines.append(f"[{'PASS' if check.passed else 'FAIL'}] {check.name}: {check.message}")
    for error in result.errors:
        lines.append(f"[ERROR] {error.get('benchmark')}: {error.get('error')}")
    lines.extend(f"note: {note}" for note in result.notes)
    return lines


def format_text(result: Result) -> str:
    """A plain text table, columns aligned."""
    table = [HEADER, *rows(result)]
    widths = [max(len(row[col]) for row in table) for col in range(len(HEADER))]
    numeric = {2, 3, 4}
    lines = header_lines(result) + [""]
    for index, row in enumerate(table):
        cells = [cell.rjust(widths[col]) if col in numeric else cell.ljust(widths[col])
                 for col, cell in enumerate(row)]
        lines.append("  ".join(cells).rstrip())
        if index == 0:
            lines.append("  ".join("-" * width for width in widths))
    footer = _footer(result)
    return "\n".join(lines + ([""] + footer if footer else [])) + "\n"


def _md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def format_markdown(result: Result) -> str:
    """A Markdown table with the same columns, the machine and run in a
    list above it, and the checks, errors and notes below."""
    lines = [f"- {_md_cell(line)}" for line in header_lines(result)] + [""]
    lines.append("| " + " | ".join(HEADER) + " |")
    lines.append("|" + "|".join(["---", "---", "---:", "---:", "---:", "---"]) + "|")
    for row in rows(result):
        cells = [f"`{row[0]}`", *row[1:]]
        lines.append("| " + " | ".join(_md_cell(cell) for cell in cells) + " |")
    footer = _footer(result)
    if footer:
        lines.append("")
        lines.extend(f"- {_md_cell(line)}" for line in footer)
    return "\n".join(lines) + "\n"
