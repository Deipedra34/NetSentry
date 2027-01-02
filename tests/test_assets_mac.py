"""MAC address helpers (src/assets/mac.py)."""

from __future__ import annotations

import pytest

from src.assets.mac import normalize_mac

MAC = "00:1a:2b:3c:4d:5e"


@pytest.mark.parametrize("text", [
    "00:1a:2b:3c:4d:5e", "00:1A:2B:3C:4D:5E", "00-1A-2B-3C-4D-5E", "001a.2b3c.4d5e", "001A2B3C4D5E", f" {MAC} ",
])
def test_every_notation_gives_one_form(text: str) -> None:
    assert normalize_mac(text) == MAC


@pytest.mark.parametrize("text", [
    "", "00:1a:2b:3c:4d", "00:1a:2b:3c:4d:5e:6f", "00:1a:2b:3c:4d:zz", "00:1a-2b:3c-4d:5e", "0:1a:2b:3c:4d:5e",
    "192.0.2.1", "::1", "<script>", "00:1a:2b:3c:4d:5e\nx",
])
def test_anything_else_is_refused(text: str) -> None:
    assert normalize_mac(text) is None
