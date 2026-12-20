"""Tests for PacketView, the read-only packet plugins receive."""

from __future__ import annotations

import dataclasses
from datetime import datetime, timezone

import pytest

from src.packet_info import PacketInfo
from src.plugins.api import PacketView


class FakeScapyPacket:
    """Stands in for the Scapy object a live capture carries."""


def _packet(**fields: object) -> PacketInfo:
    defaults: dict = {"timestamp": 1000.0, "src_ip": "192.0.2.1", "dst_ip": "198.51.100.2", "protocol": "TCP"}
    defaults.update(fields)
    return PacketInfo(**defaults)


def test_every_packet_info_field_except_raw_packet_is_copied() -> None:
    info = {f.name for f in dataclasses.fields(PacketInfo)}
    view = {f.name for f in dataclasses.fields(PacketView)}
    assert view == info - {"raw_packet"}


def test_the_fields_keep_their_order_and_defaults() -> None:
    for info_field in dataclasses.fields(PacketInfo):
        if info_field.name == "raw_packet":
            continue
        view_field = next(f for f in dataclasses.fields(PacketView) if f.name == info_field.name)
        assert view_field.default == info_field.default


def test_values_are_copied_from_the_packet() -> None:
    expires = datetime(2030, 1, 1, tzinfo=timezone.utc)
    packet = _packet(
        src_port=40000, dst_port=23, tcp_flags="S", length=60, ip_version=4,
        dns_qname="example.com", tls_cert_not_after=expires,
        ipv6_extension_headers=("hop-by-hop",), interface="eth0",
    )
    view = PacketView.from_packet(packet)
    assert view.timestamp == 1000.0
    assert (view.src_ip, view.dst_ip, view.src_port, view.dst_port) == ("192.0.2.1", "198.51.100.2", 40000, 23)
    assert view.tcp_flags == "S" and view.is_syn
    assert view.dns_qname == "example.com"
    assert view.tls_cert_not_after == expires
    assert view.ipv6_extension_headers == ("hop-by-hop",)
    assert view.interface == "eth0"


def test_the_scapy_object_is_never_exposed() -> None:
    view = PacketView.from_packet(_packet(raw_packet=FakeScapyPacket()))
    assert not hasattr(view, "raw_packet")
    for f in dataclasses.fields(view):
        assert not isinstance(getattr(view, f.name), FakeScapyPacket)


def test_the_view_is_immutable() -> None:
    view = PacketView.from_packet(_packet())
    with pytest.raises(dataclasses.FrozenInstanceError):
        view.src_ip = "203.0.113.9"  # type: ignore[misc]
    with pytest.raises((AttributeError, TypeError)):
        view.extra = 1  # type: ignore[attr-defined]


def test_lists_become_tuples() -> None:
    packet = _packet(ra_prefixes=["2001:db8::/64"], ipv6_extension_headers=["fragment"])
    view = PacketView.from_packet(packet)
    assert view.ra_prefixes == ("2001:db8::/64",)
    assert view.ipv6_extension_headers == ("fragment",)


def test_changing_the_packet_afterwards_does_not_change_the_view() -> None:
    packet = _packet()
    view = PacketView.from_packet(packet)
    packet.src_ip = "203.0.113.9"
    assert view.src_ip == "192.0.2.1"


def test_missing_attributes_get_the_defaults() -> None:
    class Minimal:
        timestamp = 5.0

    view = PacketView.from_packet(Minimal())
    assert view.timestamp == 5.0
    assert view.src_ip is None and view.is_arp is False and view.length == 0
    assert not view.is_syn


def test_syn_ack_is_not_a_connection_attempt() -> None:
    assert not PacketView.from_packet(_packet(tcp_flags="SA")).is_syn


def test_the_fast_path_builds_the_same_view_as_the_dataclass_init() -> None:
    packet = _packet(
        src_port=1, dst_port=2, tcp_flags="PA", icmp_type=8, icmp_code=0, is_arp=False,
        dns_qname="a.example", dns_qtype="TXT", tls_ja3="0" * 32, dhcp_message_type="ACK",
        length=1500, ip_length=1480, ip_version=6, hop_limit=64, flow_label=7,
        ipv6_extension_headers=("fragment",), is_fragment=True, ndp_target="fe80::1",
        ra_router_lifetime=1800, ra_prefixes=("2001:db8::/64",), dhcpv6_message_type="REPLY",
    )
    expected = PacketView(**{
        f.name: getattr(packet, f.name) for f in dataclasses.fields(PacketView)
    })
    assert PacketView.from_packet(packet) == expected


def test_a_view_built_by_the_fast_path_is_still_frozen() -> None:
    view = PacketView.from_packet(_packet())
    with pytest.raises(dataclasses.FrozenInstanceError):
        view.dst_port = 80  # type: ignore[misc]
    assert hash(view) == hash(PacketView.from_packet(_packet()))
