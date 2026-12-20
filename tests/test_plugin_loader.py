"""Tests for importing plugin code (src/plugins/loader.py)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Iterator

import pytest

from src.plugins.hashing import read_sources
from src.plugins.loader import PluginLoadError, find_plugin_class, import_plugin, short_reason
from src.plugins.paths import locate_plugin


@pytest.fixture
def plugin_dir(tmp_path: Path) -> Iterator[Path]:
    directory = tmp_path / "plugins"
    directory.mkdir()
    yield directory.resolve()
    for key in [k for k in sys.modules if k.startswith("netsentry_plugin_")]:
        del sys.modules[key]


def _load(plugin_dir: Path, name: str = "abc"):
    location = locate_plugin(name, plugin_dir)
    return import_plugin(location, read_sources(location))


def test_a_file_plugin_is_imported_under_its_unique_name(plugin_dir: Path) -> None:
    (plugin_dir / "abc.py").write_text("VALUE = 42\n")
    module = _load(plugin_dir)
    assert module.__name__ == "netsentry_plugin_abc"
    assert module.VALUE == 42
    assert sys.modules["netsentry_plugin_abc"] is module


def test_sys_path_is_never_changed(plugin_dir: Path) -> None:
    (plugin_dir / "abc.py").write_text("VALUE = 1\n")
    before = list(sys.path)
    _load(plugin_dir)
    assert sys.path == before
    assert str(plugin_dir) not in sys.path


def test_the_verified_bytes_are_what_runs(plugin_dir: Path) -> None:
    path = plugin_dir / "abc.py"
    path.write_text("VALUE = 'verified'\n")
    location = locate_plugin("abc", plugin_dir)
    sources = read_sources(location)
    # swapped after the bytes were read (and hashed): never executed
    path.write_text("VALUE = 'swapped'\n")
    module = import_plugin(location, sources)
    assert module.VALUE == "verified"


@pytest.mark.parametrize(
    "code, reason",
    [
        ("def broken(:\n", "SyntaxError"),
        ("raise ValueError('nope')\n", "ValueError: nope"),
        ("import sys\nsys.exit(3)\n", "SystemExit: 3"),
        ("raise GeneratorExit()\n", "GeneratorExit"),
        ("import netsentry_does_not_exist\n", "ModuleNotFoundError"),
    ],
)
def test_a_failed_import_is_captured_and_cleaned_up(plugin_dir: Path, code: str, reason: str) -> None:
    (plugin_dir / "abc.py").write_text(code)
    with pytest.raises(PluginLoadError, match="import failed") as caught:
        _load(plugin_dir)
    assert reason in str(caught.value)
    assert "netsentry_plugin_abc" not in sys.modules


def test_keyboard_interrupt_is_passed_on_after_cleanup(plugin_dir: Path) -> None:
    (plugin_dir / "abc.py").write_text("raise KeyboardInterrupt\n")
    with pytest.raises(KeyboardInterrupt):
        _load(plugin_dir)
    assert "netsentry_plugin_abc" not in sys.modules


def test_a_name_already_loaded_is_refused(plugin_dir: Path) -> None:
    (plugin_dir / "abc.py").write_text("VALUE = 1\n")
    _load(plugin_dir)
    with pytest.raises(PluginLoadError, match="already loaded"):
        _load(plugin_dir)


def test_a_failure_in_one_plugin_leaves_another_loaded(plugin_dir: Path) -> None:
    (plugin_dir / "good_one.py").write_text("VALUE = 1\n")
    (plugin_dir / "bad_one.py").write_text("raise RuntimeError('x')\n")
    good = _load(plugin_dir, "good_one")
    with pytest.raises(PluginLoadError):
        _load(plugin_dir, "bad_one")
    assert sys.modules["netsentry_plugin_good_one"] is good


def test_tracebacks_use_the_plugin_display_name(plugin_dir: Path) -> None:
    (plugin_dir / "abc.py").write_text("def boom():\n    raise ValueError('x')\n")
    module = _load(plugin_dir)
    with pytest.raises(ValueError) as caught:
        module.boom()
    assert caught.traceback[-1].path == Path("plugins/abc.py") or "plugins/abc.py" in str(caught.traceback[-1].path)


def test_short_reasons_are_one_clean_line() -> None:
    assert short_reason(ValueError("a\nb\x1b[31m")) == "ValueError: a b [31m"
    assert short_reason(RuntimeError()) == "RuntimeError"
    assert len(short_reason(ValueError("x" * 1000))) == 200


def _package(plugin_dir: Path, files: dict) -> None:
    for relative, text in files.items():
        path = plugin_dir / "abc" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def test_a_package_plugin_imports_its_submodules(plugin_dir: Path) -> None:
    _package(plugin_dir, {
        "__init__.py": "from .rules import LIMIT\nfrom .sub import deep\nVALUE = LIMIT + deep.EXTRA\n",
        "rules.py": "LIMIT = 40\n",
        "sub/__init__.py": "",
        "sub/deep.py": "EXTRA = 2\n",
    })
    module = _load(plugin_dir)
    assert module.VALUE == 42
    assert sys.modules["netsentry_plugin_abc.rules"].LIMIT == 40
    assert "netsentry_plugin_abc.sub.deep" in sys.modules


def test_package_submodules_also_come_from_the_verified_bytes(plugin_dir: Path) -> None:
    _package(plugin_dir, {"__init__.py": "from .rules import VALUE\n", "rules.py": "VALUE = 'verified'\n"})
    location = locate_plugin("abc", plugin_dir)
    sources = read_sources(location)
    (plugin_dir / "abc" / "rules.py").write_text("VALUE = 'swapped'\n")
    (plugin_dir / "abc" / "added.py").write_text("X = 1\n")
    module = import_plugin(location, sources)
    assert module.VALUE == "verified"


def test_a_package_cannot_import_files_that_were_not_verified(plugin_dir: Path) -> None:
    _package(plugin_dir, {"__init__.py": "from . import added\n"})
    location = locate_plugin("abc", plugin_dir)
    sources = read_sources(location)
    (plugin_dir / "abc" / "added.py").write_text("X = 1\n")
    with pytest.raises(PluginLoadError, match="ImportError"):
        import_plugin(location, sources)


def test_a_failing_package_leaves_no_module_and_no_finder(plugin_dir: Path) -> None:
    _package(plugin_dir, {"__init__.py": "from . import rules\nraise SystemExit(1)\n", "rules.py": ""})
    finders = list(sys.meta_path)
    with pytest.raises(PluginLoadError, match="SystemExit"):
        _load(plugin_dir)
    assert not [k for k in sys.modules if k.startswith("netsentry_plugin_abc")]
    assert sys.meta_path == finders


def test_the_finder_is_gone_after_a_successful_import(plugin_dir: Path) -> None:
    _package(plugin_dir, {"__init__.py": "", "late.py": "X = 1\n"})
    finders = list(sys.meta_path)
    module = _load(plugin_dir)
    assert sys.meta_path == finders
    assert module.__path__ == []
    with pytest.raises(ImportError):
        __import__("netsentry_plugin_abc.late")


HEADER = "from src.plugins.api import BasePlugin, PluginInfo\n"
CLASS = (
    "class {cls}(BasePlugin):\n"
    "    info = PluginInfo(name='abc', version='1', api_version=1)\n"
    "    def process_packet(self, packet):\n"
    "        return None\n"
)


def test_the_plugin_class_is_found(plugin_dir: Path) -> None:
    (plugin_dir / "abc.py").write_text(HEADER + CLASS.format(cls="Abc"))
    plugin_class = find_plugin_class(_load(plugin_dir))
    assert plugin_class.__name__ == "Abc"


def test_imported_base_classes_do_not_count(plugin_dir: Path) -> None:
    (plugin_dir / "abc.py").write_text(HEADER + "from src.plugins.api import BasePlugin as Base\n")
    with pytest.raises(PluginLoadError, match="defines no BasePlugin subclass"):
        find_plugin_class(_load(plugin_dir))


def test_two_plugin_classes_are_ambiguous(plugin_dir: Path) -> None:
    (plugin_dir / "abc.py").write_text(HEADER + CLASS.format(cls="One") + CLASS.format(cls="Two"))
    with pytest.raises(PluginLoadError, match=r"more than one BasePlugin subclass \(One, Two\)"):
        find_plugin_class(_load(plugin_dir))


def test_an_abstract_plugin_class_is_refused(plugin_dir: Path) -> None:
    (plugin_dir / "abc.py").write_text(HEADER + "class Abc(BasePlugin):\n    info = None\n")
    with pytest.raises(PluginLoadError, match="does not implement process_packet"):
        find_plugin_class(_load(plugin_dir))


def test_a_package_may_define_its_class_in_a_submodule(plugin_dir: Path) -> None:
    _package(plugin_dir, {"__init__.py": "from .impl import Abc\n", "impl.py": HEADER + CLASS.format(cls="Abc")})
    assert find_plugin_class(_load(plugin_dir)).__name__ == "Abc"


def test_a_class_from_another_plugin_does_not_count(plugin_dir: Path) -> None:
    (plugin_dir / "other.py").write_text(HEADER + CLASS.format(cls="Other"))
    _load(plugin_dir, "other")
    (plugin_dir / "abc.py").write_text("from netsentry_plugin_other import Other\n")
    with pytest.raises(PluginLoadError, match="defines no BasePlugin subclass"):
        find_plugin_class(_load(plugin_dir))
