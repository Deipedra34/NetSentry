#!/usr/bin/env python3
"""Checks that NetSentry's version is consistent.

    python scripts/check_version.py            # the version itself
    python scripts/check_version.py v3.3.0     # ... and that a tag matches it

The version lives in one place, `__version__` in src/__init__.py. It must be
a semantic version (MAJOR.MINOR.PATCH, optionally with a pre-release part
such as 3.4.0-rc.1). When CHANGELOG.md exists it must have a section for
that version. Given a tag (with or without the leading "v"), the tag must
name exactly that version -- the release workflow runs this before
publishing anything.

Exit status: 0 when everything matches, 1 when something doesn't, 2 for
a malformed tag or an unreadable version file.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
VERSION_FILE = REPO_ROOT / "src" / "__init__.py"
CHANGELOG_FILE = REPO_ROOT / "CHANGELOG.md"

SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?$")
_VERSION_LINE = re.compile(r"""^__version__\s*=\s*["']([^"']+)["']\s*$""", re.MULTILINE)


class VersionError(Exception):
    """A problem that stops the check from running at all (exit status 2)."""


def read_version(path: Path = VERSION_FILE) -> str:
    """__version__ from path, read as text so nothing gets imported."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise VersionError(f"cannot read {path}: {exc.strerror or exc}") from exc
    match = _VERSION_LINE.search(text)
    if match is None:
        raise VersionError(f"no __version__ = \"...\" line in {path}")
    return match.group(1)


def tag_version(tag: str) -> str:
    """The version a tag names: "v3.3.0" and "3.3.0" both mean 3.3.0.
    Raises VersionError for anything that isn't a semantic version."""
    value = tag.strip()
    if value.startswith("refs/tags/"):
        value = value[len("refs/tags/"):]
    if value[:1] in ("v", "V"):
        value = value[1:]
    if not SEMVER.match(value):
        raise VersionError(f"tag {tag!r} is not a version tag like v1.2.3")
    return value


def is_prerelease(version: str) -> bool:
    """True for versions with a pre-release part, e.g. 3.4.0-rc.1."""
    return "-" in version


def check(version: str, tag: Optional[str] = None, changelog: Optional[Path] = CHANGELOG_FILE) -> List[str]:
    """Every inconsistency found, as readable messages (empty when fine)."""
    problems: List[str] = []
    if not SEMVER.match(version):
        problems.append(f"__version__ {version!r} is not a semantic version like 1.2.3")
    if tag is not None:
        wanted = tag_version(tag)
        if wanted != version:
            problems.append(
                f"tag {tag!r} does not match the project version {version!r} in src/__init__.py; "
                "bump the version (and CHANGELOG.md) first, or tag the right commit"
            )
    if changelog is not None and changelog.exists():
        text = changelog.read_text(encoding="utf-8")
        if not re.search(rf"^## \[{re.escape(version)}\]", text, re.MULTILINE):
            problems.append(f"CHANGELOG.md has no '## [{version}]' section")
    return problems


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Check that NetSentry's version is consistent.")
    parser.add_argument("tag", nargs="?", help="a release tag to compare with, e.g. v3.3.0")
    parser.add_argument("--version-file", type=Path, default=VERSION_FILE, help=argparse.SUPPRESS)
    parser.add_argument("--changelog", type=Path, default=CHANGELOG_FILE, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    try:
        version = read_version(args.version_file)
        problems = check(version, args.tag, args.changelog)
    except VersionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    if problems:
        return 1
    suffix = f" (tag {args.tag})" if args.tag else ""
    kind = "pre-release" if is_prerelease(version) else "release"
    print(f"NetSentry {version}: consistent {kind}{suffix}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
