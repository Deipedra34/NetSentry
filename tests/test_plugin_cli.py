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


def test_plugins_hash_prints_the_loader_pin(plugin_dir: Path) -> None:
    path = write_plugin(plugin_dir, "abc")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    code, text = _run(cli.plugins_hash, _config(plugin_dir, []), "abc")
    assert code == 0
    assert f"sha256 of plugins/abc.py: {digest}" in text
    assert f'    - name: abc\n      sha256: "{digest}"' in text


def test_the_printed_pin_is_accepted_by_the_loader(plugin_dir: Path) -> None:
    from src.plugins.host import ACTIVE, build_plugin_host

    package = plugin_dir / "pkg_plugin"
    package.mkdir()
    package.chmod(0o755)
    from tests.plugin_helpers import plugin_source

    (package / "__init__.py").write_text(plugin_source("pkg_plugin"))
    _, text = _run(cli.plugins_hash, _config(plugin_dir, []), "pkg_plugin")
    pin = text.split("sha256: \"")[1].split("\"")[0]
    host = build_plugin_host(_config(plugin_dir, [{"name": "pkg_plugin", "sha256": pin}], require_hash=True))
    assert host is not None and host.record("pkg_plugin").status == ACTIVE


def test_plugins_hash_errors(plugin_dir: Path, capsys) -> None:
    assert cli.plugins_hash(_config(plugin_dir, []), "missing_one") == 1
    assert "neither plugins/missing_one.py" in capsys.readouterr().err
    assert cli.plugins_hash(_config(plugin_dir, []), "../etc") == 1
    assert "invalid plugin name" in capsys.readouterr().err


def test_plugins_hash_warns_about_unsafe_permissions(plugin_dir: Path, capsys) -> None:
    import os

    path = write_plugin(plugin_dir, "abc")
    if os.name == "nt":
        return
    path.chmod(0o666)
    assert cli.plugins_hash(_config(plugin_dir, []), "abc", out=io.StringIO()) == 0
    assert "would refuse to load it" in capsys.readouterr().err


def test_main_runs_plugins_hash(plugin_dir: Path) -> None:
    write_plugin(plugin_dir, "abc")
    with patch("main.load_config", return_value=_config(plugin_dir, [])), patch("main.setup_logging"), \
            patch("main.NetworkSniffer") as sniffer:
        assert main.main(["--plugins-hash", "abc"]) == 0
    sniffer.assert_not_called()


GOOD = """
def process_packet(self, packet):
    if packet.dst_port == 23:
        return [PluginEvent("hit", packet.src_ip, "telnet")]
    return None
def selftest(self):
    assert self.ctx.state is None  # no state store during checks
"""


def test_check_plugins_passes_good_plugins(plugin_dir: Path) -> None:
    write_plugin(plugin_dir, "abc", GOOD)
    code, text = _run(cli.check_plugins, _config(plugin_dir, [{"name": "abc"}]))
    assert code == 0, text
    assert "[PASS] abc 1.0 (sha256" in text and "NOT pinned" in text and "1 synthetic event(s)" in text


def test_check_plugins_fails_broken_plugins(plugin_dir: Path) -> None:
    write_plugin(plugin_dir, "good_one", GOOD)
    write_plugin(plugin_dir, "selftest_bad", """
        def process_packet(self, packet):
            return None
        def selftest(self):
            raise AssertionError("expected 3 rules")
    """)
    write_plugin(plugin_dir, "crashy_one", """
        def process_packet(self, packet):
            return [PluginEvent("hit", "not an ip", "x")]
    """)
    write_plugin(plugin_dir, "syntax_bad", source="def broken(:\n")
    load = [{"name": n} for n in ("good_one", "selftest_bad", "crashy_one", "syntax_bad", "missing_one")]
    code, text = _run(cli.check_plugins, _config(plugin_dir, load))
    assert code == 1
    assert "[PASS] good_one" in text
    assert "[FAIL] selftest_bad: selftest failed: AssertionError: expected 3 rules" in text
    assert "[FAIL] crashy_one: " in text and "error(s) on synthetic packets" in text
    assert "[FAIL] syntax_bad: failed: import failed: SyntaxError" in text
    assert "[FAIL] missing_one: refused: neither" in text


def test_check_plugins_with_nothing_listed(plugin_dir: Path) -> None:
    code, text = _run(cli.check_plugins, _config(plugin_dir, [], enabled=False))
    assert code == 0
    assert "plugins.enabled is false" in text and "No plugins are listed" in text


def test_check_plugins_fails_on_invalid_entries(plugin_dir: Path) -> None:
    code, text = _run(cli.check_plugins, _config(plugin_dir, [{"name": "../x"}]))
    assert code == 1 and "is invalid and skipped" in text


def test_synthetic_packets_carry_no_scapy_object() -> None:
    assert all(packet.raw_packet is None for packet in cli.synthetic_packets())


def test_main_runs_check_plugins(plugin_dir: Path) -> None:
    write_plugin(plugin_dir, "abc", GOOD)
    with patch("main.load_config", return_value=_config(plugin_dir, [{"name": "abc"}])), \
            patch("main.setup_logging"), patch("main.NetworkSniffer") as sniffer:
        assert main.main(["--check-plugins"]) == 0
    sniffer.assert_not_called()


def test_new_plugin_writes_a_skeleton_that_passes_the_checks(plugin_dir: Path) -> None:
    config = _config(plugin_dir, [{"name": "my_watch"}])
    code, text = _run(cli.new_plugin, config, "my_watch")
    assert code == 0
    path = plugin_dir / "my_watch.py"
    source = path.read_text()
    assert "class MyWatch(BasePlugin):" in source and "def selftest(self):" in source
    assert "    - name: my_watch" in text
    import os

    if os.name != "nt":
        assert path.stat().st_mode & 0o022 == 0
    code, text = _run(cli.check_plugins, config)
    assert code == 0, text
    assert "[PASS] my_watch 0.1.0" in text and "0 synthetic event(s)" in text  # never reports anything


def test_new_plugin_never_overwrites(plugin_dir: Path, capsys) -> None:
    (plugin_dir / "my_watch.py").write_text("# mine\n")
    assert cli.new_plugin(_config(plugin_dir, []), "my_watch", out=io.StringIO()) == 1
    assert "already exists" in capsys.readouterr().err
    assert (plugin_dir / "my_watch.py").read_text() == "# mine\n"
    (plugin_dir / "pkg_watch").mkdir()
    assert cli.new_plugin(_config(plugin_dir, []), "pkg_watch", out=io.StringIO()) == 1


def test_new_plugin_validates_the_name(plugin_dir: Path, capsys) -> None:
    for bad in ("../evil", "Bad", "ab", "con"):
        assert cli.new_plugin(_config(plugin_dir, []), bad, out=io.StringIO()) == 1
    assert "invalid plugin name" in capsys.readouterr().err
    assert list(plugin_dir.iterdir()) == []


def test_new_plugin_creates_a_private_directory(tmp_path: Path, monkeypatch) -> None:
    import os

    monkeypatch.chdir(tmp_path)
    config = _config(tmp_path / "plugins", [])
    assert cli.new_plugin(config, "my_watch", out=io.StringIO()) == 0
    assert (tmp_path / "plugins" / "my_watch.py").exists()
    if os.name != "nt":
        assert (tmp_path / "plugins").stat().st_mode & 0o022 == 0


def test_new_plugin_refuses_the_working_directory(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.chdir(tmp_path)
    assert cli.new_plugin(_config(Path("."), []), "my_watch", out=io.StringIO()) == 1
    assert "working directory" in capsys.readouterr().err


def test_main_runs_new_plugin(plugin_dir: Path) -> None:
    with patch("main.load_config", return_value=_config(plugin_dir, [])), patch("main.setup_logging"), \
            patch("main.NetworkSniffer") as sniffer:
        assert main.main(["--new-plugin", "my_watch"]) == 0
    sniffer.assert_not_called()
