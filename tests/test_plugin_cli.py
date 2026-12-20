"""Tests for the plugin command-line tools (src/plugins/cli.py, main.py)."""

from __future__ import annotations

import hashlib
import io
from pathlib import Path
from unittest.mock import patch

import main
from src.config import Config
from src.plugins import cli
from tests.plugin_helpers import plugin_dir, write_plugin

__all__ = ["plugin_dir"]


def _config(plugin_dir: Path, load: list, **settings: object) -> Config:
    config = Config()
    config.plugins.enabled = True
    config.plugins.directory = str(plugin_dir)
    config.plugins.load = load
    for key, value in settings.items():
        setattr(config.plugins, key, value)
    return config


def _run(function, *args: object) -> tuple:
    out = io.StringIO()
    code = function(*args, out=out)
    return code, out.getvalue()


def test_list_plugins_shows_configured_and_unlisted_without_importing(plugin_dir: Path, tmp_path: Path) -> None:
    marker = tmp_path / "imported.marker"
    write_plugin(plugin_dir, "abc")
    pinned = write_plugin(plugin_dir, "pinned_one")
    (plugin_dir / "sneaky.py").write_text(f"open({str(marker)!r}, 'w').write('x')\n")
    (plugin_dir / "pkg_plugin").mkdir()
    (plugin_dir / "pkg_plugin" / "__init__.py").write_text(f"open({str(marker)!r}, 'w').write('x')\n")
    (plugin_dir / "README.md").write_text("notes")
    pin = hashlib.sha256(pinned.read_bytes()).hexdigest()
    config = _config(plugin_dir, [{"name": "abc"}, {"name": "pinned_one", "sha256": pin}, {"name": "gone_one"}])
    code, text = _run(cli.list_plugins, config)
    assert code == 0
    assert "[ready]   abc: plugins/abc.py, sha256" in text and "(NOT pinned)" in text
    assert f"pinned_one: plugins/pinned_one.py, sha256 {pin[:12]} (pinned)" in text
    assert "[refused] gone_one: neither" in text
    assert "Not enabled (in the directory, never imported):\n  pkg_plugin/\n  sneaky.py\n" in text
    assert "README.md" not in text
    assert not marker.exists()


def test_list_plugins_reports_config_problems_and_a_missing_directory(tmp_path: Path) -> None:
    config = _config(tmp_path / "nope", [{"name": "abc"}, {"name": "../x"}], enabled=False)
    code, text = _run(cli.list_plugins, config)
    assert code == 0
    assert "disabled (plugins.enabled is false)" in text
    assert "is invalid and skipped" in text
    assert "does not exist" in text
    assert "[refused] abc: the plugin directory can't be used" in text


def test_list_plugins_with_nothing_configured(plugin_dir: Path) -> None:
    code, text = _run(cli.list_plugins, _config(plugin_dir, []))
    assert "Configured (plugins.load):\n  none" in text
    assert "never imported):\n  none" in text


def test_main_runs_list_plugins_without_capture(plugin_dir: Path) -> None:
    config = _config(plugin_dir, [])
    with patch("main.load_config", return_value=config), patch("main.setup_logging"), \
            patch("main.NetworkSniffer") as sniffer, patch("main.Database") as database:
        assert main.main(["--list-plugins"]) == 0
    sniffer.assert_not_called()
    database.assert_not_called()
