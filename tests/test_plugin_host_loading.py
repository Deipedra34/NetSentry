"""Tests for loading plugins in PluginHost (src/plugins/host.py)."""

from __future__ import annotations

import hashlib
import logging
from pathlib import Path

import pytest

from src.plugins import registry
from src.plugins.host import ACTIVE, FAILED, REFUSED
from tests.plugin_helpers import make_host, plugin_dir, plugin_source, write_plugin

__all__ = ["plugin_dir"]


def test_a_listed_plugin_is_loaded_and_set_up(plugin_dir: Path, tmp_path: Path) -> None:
    write_plugin(plugin_dir, "abc", body="""
        def setup(self, ctx):
            super().setup(ctx)
            self.ports = ctx.settings["ports"]
        def process_packet(self, packet):
            return None
    """)
    host = make_host(plugin_dir, [{"name": "abc", "config": {"ports": [23]}}], state_root=tmp_path / "state")
    host.load()
    record = host.record("abc")
    assert record is not None and record.status == ACTIVE
    assert record.plugin.ports == [23]
    assert (record.version, record.description, record.author) == ("1.0", "test plugin", "tests")
    assert record.pinned is False
    assert record.sha256 == hashlib.sha256((plugin_dir / "abc.py").read_bytes()).hexdigest()
    assert registry.lookup("plugin_abc_hit") is not None
    assert host.active == [record]


def test_settings_are_a_deep_copy(plugin_dir: Path) -> None:
    write_plugin(plugin_dir, "abc", body="""
        def setup(self, ctx):
            ctx.settings["ports"].append(99)
        def process_packet(self, packet):
            return None
    """)
    load = [{"name": "abc", "config": {"ports": [23]}}]
    host = make_host(plugin_dir, load)
    host.load()
    assert host.record("abc").entry.config == {"ports": [23]}


def test_unlisted_files_are_never_imported(plugin_dir: Path, tmp_path: Path) -> None:
    marker = tmp_path / "imported.marker"
    write_plugin(plugin_dir, "abc")
    (plugin_dir / "sneaky.py").write_text(f"open({str(marker)!r}, 'w').write('x')\n")
    (plugin_dir / "sneaky.py").chmod(0o644)
    host = make_host(plugin_dir, [{"name": "abc"}])
    host.load()
    assert not marker.exists()
    assert [r.name for r in host.records] == ["abc"]


def test_a_matching_pin_loads_and_a_wrong_pin_is_refused(plugin_dir: Path) -> None:
    good = write_plugin(plugin_dir, "good_one")
    write_plugin(plugin_dir, "bad_one")
    pin = hashlib.sha256(good.read_bytes()).hexdigest()
    host = make_host(plugin_dir, [{"name": "good_one", "sha256": pin}, {"name": "bad_one", "sha256": "0" * 64}])
    host.load()
    assert host.record("good_one").status == ACTIVE and host.record("good_one").pinned
    bad = host.record("bad_one")
    assert bad.status == REFUSED
    assert "expected " + "0" * 64 in bad.reason and "actual" in bad.reason


def test_require_hash_refuses_unpinned_plugins(plugin_dir: Path, tmp_path: Path) -> None:
    marker = tmp_path / "ran.marker"
    write_plugin(plugin_dir, "abc", source=f"open({str(marker)!r}, 'w').write('x')\n")
    host = make_host(plugin_dir, [{"name": "abc"}], require_hash=True)
    host.load()
    assert host.record("abc").status == REFUSED
    assert "require_hash" in host.record("abc").reason
    assert not marker.exists()


@pytest.mark.parametrize(
    "source, reason",
    [
        ("def broken(:\n", "import failed: SyntaxError"),
        ("import sys\nsys.exit(1)\n", "import failed: SystemExit"),
        ("X = 1\n", "defines no BasePlugin subclass"),
        (plugin_source("other"), "info.name is 'other'"),
        (plugin_source("abc").replace("api_version=1", "api_version=2"), "targets plugin API 2"),
        (plugin_source("abc", event_types="{}"), "declares no event types"),
    ],
)
def test_broken_plugins_fail_alone(plugin_dir: Path, source: str, reason: str) -> None:
    write_plugin(plugin_dir, "abc", source=source)
    write_plugin(plugin_dir, "good_one")
    host = make_host(plugin_dir, [{"name": "abc"}, {"name": "good_one"}])
    host.load()
    assert host.record("abc").status == FAILED
    assert reason in host.record("abc").reason
    assert host.record("good_one").status == ACTIVE


def test_a_plugin_failing_in_setup_never_receives_packets(plugin_dir: Path) -> None:
    write_plugin(plugin_dir, "abc", body="""
        def setup(self, ctx):
            raise RuntimeError("no config")
        def process_packet(self, packet):
            return None
    """)
    host = make_host(plugin_dir, [{"name": "abc"}])
    host.load()
    record = host.record("abc")
    assert record.status == FAILED and record.reason == "setup failed: RuntimeError: no config"
    assert record.plugin is None
    assert registry.lookup("plugin_abc_hit") is None
    assert host.active == []


def test_setup_raising_system_exit_is_contained(plugin_dir: Path) -> None:
    write_plugin(plugin_dir, "abc", body="""
        def setup(self, ctx):
            raise SystemExit(2)
        def process_packet(self, packet):
            return None
    """)
    host = make_host(plugin_dir, [{"name": "abc"}])
    host.load()
    assert host.record("abc").reason == "setup failed: SystemExit: 2"


def test_a_type_collision_fails_the_second_plugin(plugin_dir: Path) -> None:
    declared = '{{"{}": {{"label": "X", "default_severity": "low"}}}}'
    write_plugin(plugin_dir, "foo", source=plugin_source("foo", event_types=declared.format("bar_baz")))
    write_plugin(plugin_dir, "foo_bar", source=plugin_source("foo_bar", event_types=declared.format("baz")))
    host = make_host(plugin_dir, [{"name": "foo"}, {"name": "foo_bar"}])
    host.load()
    assert host.record("foo").status == ACTIVE
    assert host.record("foo_bar").status == FAILED
    assert "already registered by plugin 'foo'" in host.record("foo_bar").reason


def test_a_missing_plugin_directory_refuses_every_plugin(tmp_path: Path) -> None:
    host = make_host(tmp_path / "nope", [{"name": "abc"}, {"name": "xyz"}])
    host.load()
    assert [r.status for r in host.records] == [REFUSED, REFUSED]
    assert "does not exist" in host.records[0].reason


def test_startup_logs_the_privilege_warning_and_each_plugin(
    plugin_dir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    pinned = write_plugin(plugin_dir, "pinned_one")
    write_plugin(plugin_dir, "loose_one")
    pin = hashlib.sha256(pinned.read_bytes()).hexdigest()
    host = make_host(plugin_dir, [{"name": "pinned_one", "sha256": pin}, {"name": "loose_one"}, {"name": "gone_one"}])
    with caplog.at_level(logging.INFO, logger="netsentry.plugins"):
        host.load()
    text = caplog.text
    assert "full privileges (user " in text and "NOT sandboxed" in text
    assert f"Plugin pinned_one 1.0 loaded (sha256 {pin}, pinned)" in text
    assert "Plugin loose_one 1.0 loaded" in text and "NOT pinned" in text
    assert "Plugin loose_one is not pinned to a hash" in text
    assert "Plugin gone_one refused" in text
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING and "NOT sandboxed" in r.getMessage()]
    assert len(warnings) == 1


def test_no_privilege_warning_when_nothing_loaded(plugin_dir: Path, caplog: pytest.LogCaptureFixture) -> None:
    host = make_host(plugin_dir, [{"name": "abc"}])
    with caplog.at_level(logging.INFO, logger="netsentry.plugins"):
        host.load()
    assert "NOT sandboxed" not in caplog.text


def test_the_summary_never_includes_paths_or_config(plugin_dir: Path) -> None:
    write_plugin(plugin_dir, "abc")
    host = make_host(plugin_dir, [{"name": "abc", "config": {"api_key": "SECRET-VALUE"}}])
    host.load()
    summary = host.record("abc").summary()
    assert set(summary) == {
        "name", "version", "description", "author", "status", "reason", "pinned", "sha256",
        "events_emitted", "events_dropped", "errors", "avg_ms_per_packet",
    }
    assert len(summary["sha256"]) == 12
    text = repr(summary)
    assert "SECRET-VALUE" not in text and str(plugin_dir) not in text
