"""MAC address helpers (src/assets/mac.py)."""

from __future__ import annotations

import pytest

from src.assets.mac import device_mac, is_multicast, is_randomized, normalize_mac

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


def test_multicast_bit() -> None:
    assert is_multicast("ff:ff:ff:ff:ff:ff")
    assert is_multicast("01:00:5e:00:00:fb") and is_multicast("33:33:00:00:00:01")
    assert not is_multicast(MAC)


def test_locally_administered_bit() -> None:
    for first in ("02", "06", "0a", "0e", "da"):
        assert is_randomized(f"{first}:00:00:00:00:01")
    assert not is_randomized(MAC)


def test_device_macs() -> None:
    assert device_mac("00-1A-2B-3C-4D-5E") == MAC
    assert device_mac("02:00:00:00:00:01") == "02:00:00:00:00:01"


@pytest.mark.parametrize("value", [None, "", "nonsense", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "00:00:00:00:00:00"])
def test_what_cannot_be_a_device(value: str) -> None:
    assert device_mac(value) is None
