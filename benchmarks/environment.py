"""What machine and code a result was measured on.

Every value comes from the system or is None: nothing is guessed, and a
probe that fails (no git, no /proc, an unusual OS) never stops a run.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
_TIMEOUT = 5.0

Runner = Callable[[list], Optional[str]]


def run_command(argv: list) -> Optional[str]:
    """A command's stripped standard output, or None if it can't run or
    fails. argv[0] is looked up on PATH; no shell is involved."""
    executable = shutil.which(argv[0])
    if executable is None:
        return None
    try:
        result = subprocess.run([executable, *argv[1:]], capture_output=True, text=True, timeout=_TIMEOUT,
                                cwd=REPO_ROOT, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    return result.stdout.strip()


def _safe(probe: Callable[[], Any]) -> Any:
    try:
        return probe()
    except Exception:  # noqa: BLE001 - a missing value must never stop a run
        return None


def cpu_model(run: Runner = run_command, system: Optional[str] = None,
              cpuinfo: Path = Path("/proc/cpuinfo")) -> Optional[str]:
    """The CPU's marketing name, where the OS reports one."""
    system = system or platform.system()
    if system == "Darwin":
        name = run(["sysctl", "-n", "machdep.cpu.brand_string"])
        if name:
            return name
    if system == "Linux" and cpuinfo.is_file():
        for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
            key, _, value = line.partition(":")
            if key.strip() in ("model name", "Model", "Hardware") and value.strip():
                return value.strip()
    if system == "Windows" and os.environ.get("PROCESSOR_IDENTIFIER"):
        return os.environ["PROCESSOR_IDENTIFIER"]
    return platform.processor() or None


def memory_bytes(run: Runner = run_command, system: Optional[str] = None) -> Optional[int]:
    """Physical memory in bytes, where the OS reports it."""
    system = system or platform.system()
    if system == "Darwin":
        value = run(["sysctl", "-n", "hw.memsize"])
        return int(value) if value and value.isdigit() else None
    if hasattr(os, "sysconf") and "SC_PHYS_PAGES" in getattr(os, "sysconf_names", {}):
        return int(os.sysconf("SC_PAGE_SIZE")) * int(os.sysconf("SC_PHYS_PAGES"))
    return None


def git_commit(run: Runner = run_command) -> Optional[str]:
    return run(["git", "rev-parse", "HEAD"])


def git_dirty(run: Runner = run_command) -> Optional[bool]:
    """True if tracked files have uncommitted changes (untracked files,
    such as result files, don't count); None without git."""
    status = run(["git", "status", "--porcelain", "--untracked-files=no"])
    return None if status is None else bool(status)


def netsentry_version() -> Optional[str]:
    from src import __version__

    return __version__


def capture(run: Runner = run_command, now: Optional[datetime] = None) -> Dict[str, Any]:
    """The environment record written into every result file."""
    return {
        "cpu_model": _safe(lambda: cpu_model(run)),
        "cpu_count": _safe(os.cpu_count),
        "memory_bytes": _safe(lambda: memory_bytes(run)),
        "os": _safe(platform.system),
        "os_release": _safe(platform.release),
        "os_version": _safe(platform.platform),
        "machine": _safe(platform.machine),
        "python_version": _safe(platform.python_version),
        "python_implementation": _safe(platform.python_implementation),
        "python_executable_bits": _safe(lambda: 64 if sys.maxsize > 2**32 else 32),
        "netsentry_version": _safe(netsentry_version),
        "git_commit": _safe(lambda: git_commit(run)),
        "git_dirty": _safe(lambda: git_dirty(run)),
        "date": (now or datetime.now(timezone.utc)).isoformat(timespec="seconds"),
    }


# the values compare.py warns about when two results differ in them
COMPARABLE_KEYS = ("cpu_model", "cpu_count", "os", "os_release", "python_version", "python_implementation")
