"""The shared private / public address checks as the rest of the code uses
them: auto-block, the internal/external split of the detectors, threat
intel / GeoIP lookups, SIEM normalization and chat notifications."""

from __future__ import annotations

import pytest

from src.auto_block import _is_private_or_local
from src.config import Config
from src.database import Event
from src.detectors import _is_internal
from src.notifications import NotificationDispatcher
from src.siem.normalize import normalize_event
from src.threat_intel import _is_lookup_candidate

NEVER_PUBLIC = ["fe80::1", "fe80::1%eth0", "fd00::1", "fc00::7", "::1", "::", "ff02::1", "ff0e::1", "2001:db8::1"]


@pytest.mark.parametrize("ip", NEVER_PUBLIC)
def test_ipv6_special_addresses_are_never_auto_blocked_or_looked_up(ip: str) -> None:
    assert _is_private_or_local(ip) is True
    assert _is_lookup_candidate(ip) is False


@pytest.mark.parametrize("ip", ["2606:4700::1111", "2a00:1450:4001::200e"])
def test_public_ipv6_addresses(ip: str) -> None:
    assert _is_private_or_local(ip) is False
    assert _is_lookup_candidate(ip) is True


def test_ipv4_mapped_addresses_follow_their_ipv4_address() -> None:
    assert _is_private_or_local("::ffff:10.0.0.1") is True
    assert _is_private_or_local("::ffff:45.33.1.1") is False
    assert _is_lookup_candidate("::ffff:45.33.1.1") is True


def test_detectors_internal_split_for_ipv6() -> None:
    import ipaddress

    assert _is_internal(ipaddress.ip_address("fd00::5"))
    assert _is_internal(ipaddress.ip_address("fe80::5"))
    assert _is_internal(ipaddress.ip_address("ff02::fb"))
    assert not _is_internal(ipaddress.ip_address("2606:4700::1111"))


@pytest.mark.parametrize("ip", ["0.0.0.0", "::", "0:0::0", "::ffff:0.0.0.0"])
def test_unspecified_sources_are_left_out_of_siem_records(ip: str) -> None:
    record = normalize_event(Event(event_type="DHCP_STARVATION", source_ip=ip, details="x"))
    assert "source_ip" not in record


def test_siem_records_carry_canonical_ipv6() -> None:
    record = normalize_event(
        Event(event_type="PORT_SCAN", source_ip="2606:4700:0:0::1%eth0", details="x", destination_ip="::ffff:8.8.8.8")
    )
    assert record["source_ip"] == "2606:4700::1"
    assert record["destination_ip"] == "8.8.8.8"


@pytest.mark.parametrize(
    ("ip", "shown"), [("::", ""), ("0:0::0", ""), ("2606:4700:0::1", "2606:4700::1"), ("10.0.0.1", "10.0.0.1")]
)
def test_notification_source_is_canonical_and_hides_unspecified(ip: str, shown: str) -> None:
    dispatcher = NotificationDispatcher(Config(), background=False)
    assert dispatcher.alert_for(Event(event_type="PORT_SCAN", source_ip=ip, details="x")).source_ip == shown
