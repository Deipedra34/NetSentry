"""Segments and the local networks that decide whose address is whose
(docs/assets-design.md "Local networks")."""

from __future__ import annotations

import ipaddress
from typing import Dict, Iterable, List, Optional

from src.addresses import IPAddress, IPNetwork, in_networks, parse_address, parse_network

_LINK_LOCAL = ipaddress.IPv6Network("fe80::/10")
# answers remembered per LocalNetworks; cleared when full, so a flood of
# random sources costs lookups, never memory
_CACHE_SIZE = 8192


def _is_host(address: IPAddress, networks: List[IPNetwork]) -> bool:
    """A unicast host address of one of networks: not the network or
    broadcast address of an IPv4 network."""
    for network in networks:
        if address.version == network.version and address in network:
            if network.version == 4 and network.prefixlen < 31:
                return address not in (network.network_address, network.broadcast_address)
            return True
    return False


class LocalNetworks:
    """The networks on one segment. IPv6 link-local addresses always count
    as local: they never leave the segment."""

    def __init__(self, networks: Iterable[str]) -> None:
        parsed = (parse_network(text) for text in networks)
        self.networks: List[IPNetwork] = [network for network in parsed if network is not None]
        self._answers: Dict[str, bool] = {}

    def __bool__(self) -> bool:
        return bool(self.networks)

    def contains(self, ip: str) -> bool:
        """True if ip is a host address on this segment. Anything that
        isn't a unicast address is never local."""
        known = self._answers.get(ip)
        if known is not None:
            return known
        address = parse_address(ip)
        local = (
            address is not None
            and not (address.is_multicast or address.is_unspecified or address.is_loopback)
            and (in_networks(address, [_LINK_LOCAL]) or _is_host(address, self.networks))
        )
        if len(self._answers) >= _CACHE_SIZE:
            self._answers.clear()
        self._answers[ip] = local
        return local


def segment_name(interface: str, vlan_id: Optional[int] = None) -> str:
    """"eth0", or "eth0.20" for frames tagged with VLAN 20."""
    return interface if vlan_id is None else f"{interface}.{vlan_id}"
