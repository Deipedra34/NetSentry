"""Tests for scripts/check_version.py, run against temporary version and
changelog files."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "check_version.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_version", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["check_version"] = module
    spec.loader.exec_module(module)
    return module


check_version = _load()


def _project(tmp_path: Path, version: str = "3.3.0", changelog: str | None = None) -> tuple[Path, Path]:
    version_file = tmp_path / "__init__.py"
    version_file.write_text(f'"""NetSentry."""\n\n__version__ = "{version}"\n', encoding="utf-8")
    changelog_file = tmp_path / "CHANGELOG.md"
    if changelog is not None:
        changelog_file.write_text(changelog, encoding="utf-8")
    return version_file, changelog_file


def _run(tmp_path: Path, *args: str, version: str = "3.3.0", changelog: str | None = None) -> int:
    version_file, changelog_file = _project(tmp_path, version, changelog)
    return check_version.main([*args, "--version-file", str(version_file), "--changelog", str(changelog_file)])


def test_the_real_project_version_is_consistent() -> None:
    assert check_version.main([]) == 0


def test_matching_tag_with_v_prefix(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert _run(tmp_path, "v3.3.0") == 0
    assert capsys.readouterr().out.strip() == "NetSentry 3.3.0: consistent release (tag v3.3.0)"


def test_matching_tag_without_v_prefix(tmp_path: Path) -> None:
    assert _run(tmp_path, "3.3.0") == 0


def test_full_ref_name_is_accepted(tmp_path: Path) -> None:
    assert _run(tmp_path, "refs/tags/v3.3.0") == 0


def test_mismatched_tag_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert _run(tmp_path, "v3.2.0") == 1
    error = capsys.readouterr().err
    assert "tag 'v3.2.0' does not match the project version '3.3.0'" in error


@pytest.mark.parametrize("tag", ["v3.3", "release-3.3.0", "v3.3.0.1", "vv3.3.0", "v03.3.0", "", "latest"])
def test_malformed_tag_is_rejected(tmp_path: Path, tag: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert _run(tmp_path, tag) == 2
    assert "is not a version tag like v1.2.3" in capsys.readouterr().err


def test_missing_version_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    missing = tmp_path / "nope" / "__init__.py"
    assert check_version.main(["--version-file", str(missing)]) == 2
    assert "cannot read" in capsys.readouterr().err


def test_version_file_without_a_version(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    version_file = tmp_path / "__init__.py"
    version_file.write_text('"""no version here"""\n', encoding="utf-8")
    assert check_version.main(["--version-file", str(version_file)]) == 2
    assert "no __version__" in capsys.readouterr().err


def test_version_that_is_not_semver_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert _run(tmp_path, version="3.3") == 1
    assert "is not a semantic version" in capsys.readouterr().err


def test_prerelease_versions(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert _run(tmp_path, "v3.4.0-rc.1", version="3.4.0-rc.1") == 0
    assert "consistent pre-release" in capsys.readouterr().out
    assert check_version.is_prerelease("3.4.0-rc.1") is True
    assert check_version.is_prerelease("3.4.0") is False


def test_changelog_needs_a_section_for_the_version(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert _run(tmp_path, changelog="# Changelog\n\n## [3.2.0] - 2026-11-30\n") == 1
    assert "CHANGELOG.md has no '## [3.3.0]' section" in capsys.readouterr().err
    assert _run(tmp_path, changelog="# Changelog\n\n## [3.3.0] - 2026-12-08\n") == 0


def test_tag_version() -> None:
    assert check_version.tag_version("v1.2.3") == "1.2.3"
    assert check_version.tag_version("V1.2.3") == "1.2.3"
    assert check_version.tag_version(" 1.2.3 ") == "1.2.3"
    with pytest.raises(check_version.VersionError):
        check_version.tag_version("1.2")
