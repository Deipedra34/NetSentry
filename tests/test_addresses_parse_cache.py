"""ip_from_text remembers recent parses: it must answer and fail exactly
like ipaddress.ip_address, stay bounded, and leave every detector's events
unchanged."""

from __future__ import annotations

import ipaddress

import pytest

from benchmarks.traffic import generate
from src import addresses, detectors
from src.addresses import PARSE_CACHE_SIZE, ip_from_text
from src.config import Config
from src.engine import build_detectors
from tests.test_addresses_public_cache import SPECIAL, sample


def test_answers_equal_ipaddress() -> None:
    for text in SPECIAL + sample(3_000) + SPECIAL:
        try:
            expected = ipaddress.ip_address(text)
        except ValueError:
            with pytest.raises(ValueError):
                ip_from_text(text)
            continue
        got = ip_from_text(text)
        assert got == expected and type(got) is type(expected) and str(got) == str(expected)


def test_invalid_text_raises_every_time() -> None:
    for _ in range(3):
        with pytest.raises(ValueError):
            ip_from_text("10.0.0.256")


def test_the_cache_stays_bounded() -> None:
    for text in sample(PARSE_CACHE_SIZE * 2):
        ip_from_text(text)
    assert ip_from_text.cache_info().currsize <= PARSE_CACHE_SIZE


def events(packets: list) -> list:
    found = []
    for detector in build_detectors(Config()):
        for packet in packets:
            found += [(detector.name, e.source_ip, e.details) for e in detector.process_packet(packet)]
    return found


@pytest.mark.parametrize("profile", ["benign_mix", "many_hosts", "ipv6_mix"])
def test_detector_events_match_uncached_parsing(profile: str, monkeypatch: pytest.MonkeyPatch) -> None:
    packets = generate(profile, 4_000, hosts=300, event_share=0.05, seed=5)
    cached = events(packets)
    monkeypatch.setattr(detectors, "ip_from_text", ipaddress.ip_address)
    monkeypatch.setattr(addresses, "ip_from_text", ipaddress.ip_address)
    assert events(packets) == cached and cached
