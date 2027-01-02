"""--update-oui (src/assets/oui_update.py). Every download is faked."""

from __future__ import annotations

import io
import ssl
import urllib.error
import urllib.request
from typing import Any

import pytest

from src.assets import oui_update
from src.assets.oui_update import SOURCES, SameHostRedirects, UpdateError, download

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
