"""--update-oui (src/assets/oui_update.py). Every download is faked."""

from __future__ import annotations

import io
import ssl
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, List
from unittest.mock import patch

import pytest

import main
from src.assets import oui_update
from src.assets.oui_update import SOURCES, SameHostRedirects, UpdateError, download, run

URL = SOURCES["oui.csv"][1]


class FakeResponse(io.BytesIO):
    def __init__(self, body: bytes, status: int = 200) -> None:
        super().__init__(body)
        self.status = status


def answering(body: bytes, status: int = 200) -> Any:
    def open_(request: urllib.request.Request, timeout: float) -> FakeResponse:
        assert request.full_url.startswith("https://") and 0 < timeout <= 60
        return FakeResponse(body, status)

    return open_


def failing(error: Exception) -> Any:
    def open_(request: urllib.request.Request, timeout: float) -> FakeResponse:
        raise error

    return open_


def test_sources_are_the_official_https_addresses() -> None:
    assert {registry for registry, _ in SOURCES.values()} == {"MA-L", "MA-M", "MA-S"}
    assert all(url.startswith("https://standards-oui.ieee.org/") for _, url in SOURCES.values())


def test_download() -> None:
    assert download(URL, answering(b"x" * 200_000)) == b"x" * 200_000


def test_oversized_download_is_refused() -> None:
    with pytest.raises(UpdateError, match="larger"):
        download(URL, answering(b"x" * 101), max_bytes=100)


@pytest.mark.parametrize("opener, message", [
    (answering(b"", 204), "status 204"),
    (failing(urllib.error.HTTPError(URL, 404, "no", {}, None)), "status 404"),  # type: ignore[arg-type]
    (failing(urllib.error.URLError("no route")), "no route"),
    (failing(TimeoutError("timed out")), "timed out"),
    (failing(ssl.SSLCertVerificationError("bad certificate")), "bad certificate"),
])
def test_failures_are_reported(opener: Any, message: str) -> None:
    with pytest.raises(UpdateError, match=message):
        download(URL, opener)


def test_only_https() -> None:
    with pytest.raises(UpdateError, match="https"):
        download("http://standards-oui.ieee.org/oui/oui.csv", answering(b""))


@pytest.mark.parametrize("target", [
    "https://example.com/oui.csv", "http://standards-oui.ieee.org/oui.csv", "https://standards-oui.ieee.org:444/x",
])
def test_redirects_elsewhere_are_refused(target: str) -> None:
    with pytest.raises(UpdateError, match="redirected"):
        SameHostRedirects().redirect_request(urllib.request.Request(URL), None, 302, "Found", {}, target)


def test_redirect_on_the_same_host_is_followed() -> None:
    target = "https://standards-oui.ieee.org/new/oui.csv"
    request = SameHostRedirects().redirect_request(urllib.request.Request(URL), None, 302, "Found", {}, target)
    assert request.full_url == target


def test_certificates_are_verified(monkeypatch: pytest.MonkeyPatch) -> None:
    contexts = []
    original = ssl.create_default_context
    monkeypatch.setattr(ssl, "create_default_context", lambda: contexts.append(original()) or contexts[-1])
    oui_update._default_opener()
    assert contexts[0].verify_mode == ssl.CERT_REQUIRED and contexts[0].check_hostname


def registry(kind: str = "MA-L", digits: int = 6, count: int = 1200) -> bytes:
    rows = [f"{kind},{n:0{digits}X},Vendor {n},Somewhere" for n in range(count)]
    return "\r\n".join(["Registry,Assignment,Organization Name,Organization Address", *rows]).encode()


def files(folder: Path) -> List[str]:
    return sorted(path.name for path in folder.iterdir())


def test_a_checked_download_replaces_the_old_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "new" / "oui.csv"
    assert run([str(path)], answering(registry())) == 0
    assert run([str(path)], answering(registry(count=1300))) == 0
    assert path.read_bytes() == registry(count=1300) and files(path.parent) == ["oui.csv"]
    assert "1300 entries from https://standards-oui.ieee.org/oui/oui.csv" in capsys.readouterr().out


@pytest.mark.parametrize("body, message", [
    (b"<html>maintenance</html>", "not an IEEE registry"),
    (registry(count=5), "only 5 usable"),
    (registry("MA-M", 7), "only 0 usable"),
    (b"\x00\xff" * 100, "the download is not a"),
])
def test_an_invalid_download_keeps_the_old_file(
    tmp_path: Path, body: bytes, message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "oui.csv"
    path.write_text("old")
    assert run([str(path)], answering(body)) == 1
    assert path.read_text() == "old" and files(tmp_path) == ["oui.csv"]
    assert message in capsys.readouterr().err


def test_a_failed_write_leaves_nothing_behind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def broken(*_args: Any) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(oui_update.os, "replace", broken)
    assert run([str(tmp_path / "oui.csv")], answering(registry())) == 1
    assert files(tmp_path) == [] and "Permission denied" in capsys.readouterr().err


def test_only_files_with_an_official_name(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run([str(tmp_path / "mine.csv")], failing(AssertionError("no download"))) == 1
    output = capsys.readouterr()
    assert "mine.csv: skipped" in output.out and "names no file" in output.err


def test_the_command(tmp_path: Path) -> None:
    config = tmp_path / "config.yaml"
    config.write_text(f"assets:\n  oui_paths: ['{(tmp_path / 'oui.csv').as_posix()}']\n", encoding="utf-8")
    opened: List[Any] = []

    def opener() -> Any:
        opened.append(1)
        return answering(registry())

    with (
        patch.object(oui_update, "_default_opener", opener), patch("main.setup_logging"),
        patch("main.NetworkSniffer") as sniffer, patch("main.Database") as database,
    ):
        assert main.main(["-c", str(config), "--update-oui"]) == 0
    sniffer.assert_not_called()
    database.assert_not_called()
    assert opened == [1] and (tmp_path / "oui.csv").exists()
