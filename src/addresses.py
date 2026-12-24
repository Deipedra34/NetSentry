"""One place for IP address handling, IPv4 and IPv6 alike.

Everything that parses, compares, classifies or prints an address from
packet data or configuration goes through here, so a host is always the
same string everywhere (database, cooldown keys, caches, file names):

  - parsing never raises: invalid input comes back as None
  - addresses are canonical: IPv6 compressed and lower case (so
    "2001:DB8:0:0::1" and "2001:db8::1" are one host), zone IDs
    ("fe80::1%eth0") dropped, and IPv4-mapped IPv6 addresses
    ("::ffff:192.0.2.7", how a dual-stack socket shows an IPv4 peer)
    turned into the IPv4 address they carry, so one host is never counted
    under two keys
  - "private" and "public" are defined once (is_private_address,
    is_public_address); IPv4 answers are exactly what the scattered checks
    they replace gave
  - addresses and networks are only ever built with the ipaddress module,
    never by string manipulation

Standard library only, no Scapy.
"""

from __future__ import annotations

import ipaddress
import logging
from functools import lru_cache
from typing import Iterable, List, Optional, Sequence, Union

logger = logging.getLogger("netsentry.addresses")

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

# address classes, as classify() names them
GLOBAL = "global"
PRIVATE = "private"  # IPv4 private-use ranges (RFC 1918 and friends)
LINK_LOCAL = "link_local"  # 169.254.0.0/16, fe80::/10
UNIQUE_LOCAL = "unique_local"  # fc00::/7
LOOPBACK = "loopback"
MULTICAST = "multicast"
UNSPECIFIED = "unspecified"
DOCUMENTATION = "documentation"
IPV4_MAPPED = "ipv4_mapped"  # ::ffff:0:0/96
RESERVED = "reserved"  # anything else that isn't globally routable
INVALID = "invalid"

UNIQUE_LOCAL_NETWORK = ipaddress.IPv6Network("fc00::/7")
_IPV4_MAPPED_NETWORK = ipaddress.IPv6Network("::ffff:0:0/96")
_DOCUMENTATION_NETWORKS: Sequence[IPNetwork] = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv6Network("2001:db8::/32"),
    ipaddress.IPv6Network("3fff::/20"),
)

DEFAULT_AGGREGATE_PREFIX_LENGTH = 64


# Parsing the same few thousand addresses' text over and over is a large
# share of per-packet time. Addresses are immutable, so the most recent
# answers are kept; text that isn't an address raises every time, as
# before (exceptions are never cached). Bounded like PUBLIC_CACHE_SIZE.
PARSE_CACHE_SIZE = 4096


@lru_cache(maxsize=PARSE_CACHE_SIZE)
def ip_from_text(text: str) -> IPAddress:
    """ipaddress.ip_address(text), remembered for recent text."""
    return ipaddress.ip_address(text)


def _parse_raw(value: object) -> Optional[IPAddress]:
    """value as an address with any zone ID removed, IPv4-mapped addresses
    left as they are; None if it isn't exactly one address. Surrounding
    brackets ("[2001:db8::1]", URL notation) are accepted."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        address: IPAddress = value
    else:
        text = str(value).strip()
        if text.startswith("[") and text.endswith("]"):
            text = text[1:-1]
        try:
            address = ip_from_text(text)
        except ValueError:
            return None
    if isinstance(address, ipaddress.IPv6Address) and address.scope_id:
        # rebuilt from its integer value, which carries no zone
        address = ipaddress.IPv6Address(int(address))
    return address


def parse_address(value: object) -> Optional[IPAddress]:
    """value (a string or an ipaddress object) as an address, or None if it
    isn't one. Zone IDs are dropped and an IPv4-mapped IPv6 address comes
    back as its IPv4 address. Never raises."""
    address = _parse_raw(value)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def canonical(value: object) -> Optional[str]:
    """The canonical text form of an address (see parse_address), or None
    if value isn't one."""
    address = parse_address(value)
    return str(address) if address is not None else None


def canonical_or_raw(value: object) -> str:
    """canonical(value), or value stripped and unchanged if it isn't an
    address -- for fields that may hold something else (a DUID, a MAC)."""
    address = canonical(value)
    if address is not None:
        return address
    return "" if value is None else str(value).strip()


def ip_version(value: object) -> Optional[int]:
    """4 or 6 (after IPv4-mapped conversion), or None for invalid input."""
    address = parse_address(value)
    return address.version if address is not None else None


def is_ipv6(value: object) -> bool:
    return ip_version(value) == 6


def classify(value: object) -> str:
    """The class of value: one of the module constants GLOBAL, PRIVATE,
    LINK_LOCAL, UNIQUE_LOCAL, LOOPBACK, MULTICAST, UNSPECIFIED,
    DOCUMENTATION, IPV4_MAPPED, RESERVED or INVALID. An IPv4-mapped address
    is reported as such (whatever IPv4 address it carries)."""
    address = _parse_raw(value)
    if address is None:
        return INVALID
    if isinstance(address, ipaddress.IPv6Address) and address in _IPV4_MAPPED_NETWORK:
        return IPV4_MAPPED
    if address.is_unspecified:
        return UNSPECIFIED
    if address.is_loopback:
        return LOOPBACK
    if address.is_multicast:
        return MULTICAST
    if address.is_link_local:
        return LINK_LOCAL
    if isinstance(address, ipaddress.IPv6Address) and address in UNIQUE_LOCAL_NETWORK:
        return UNIQUE_LOCAL
    if any(address.version == network.version and address in network for network in _DOCUMENTATION_NETWORKS):
        return DOCUMENTATION
    if address.is_global:
        return GLOBAL
    if isinstance(address, ipaddress.IPv4Address) and address.is_private:
        return PRIVATE
    return RESERVED


def is_private_address(value: object) -> bool:
    """True for addresses that are never treated as an outside attacker
    (never blocked automatically): loopback, unspecified, link-local,
    unique local, multicast and the other IPv6 special-purpose ranges, plus
    the IPv4 private ranges -- for IPv4 exactly `is_loopback or is_private
    or is_link_local`, as before. Invalid input counts as private, so
    callers fail closed rather than acting on garbage."""
    address = parse_address(value)
    if address is None:
        return True
    if isinstance(address, ipaddress.IPv4Address):
        return address.is_loopback or address.is_private or address.is_link_local
    return (
        address.is_loopback
        or address.is_unspecified
        or address.is_link_local
        or address.is_multicast
        or address in UNIQUE_LOCAL_NETWORK
        or address.is_private
    )


def is_public_address(value: object) -> bool:
    """True only for globally routable unicast addresses -- what's worth a
    GeoIP or threat intel lookup, and what counts as "external" for the
    beaconing and exfiltration detectors. Multicast never is (Python counts
    some multicast ranges as global). Invalid input is never public."""
    address = parse_address(value)
    if address is None:
        return False
    return _is_public(address)


# is_global walks a list of special-purpose networks on every call; the
# answer per address never changes, so the most recent ones are kept.
# Bounded, so random spoofed sources cost a cache miss, never memory.
PUBLIC_CACHE_SIZE = 4096


@lru_cache(maxsize=PUBLIC_CACHE_SIZE)
def _is_public(address: IPAddress) -> bool:
    return address.is_global and not address.is_multicast


def aggregation_prefix(value: object, prefix_length: int = DEFAULT_AGGREGATE_PREFIX_LENGTH) -> Optional[IPNetwork]:
    """The prefix_length network containing an IPv6 address (2001:db8:1:2::/64
    for 2001:db8:1:2::9), or None for IPv4 and invalid input."""
    address = parse_address(value)
    if not isinstance(address, ipaddress.IPv6Address):
        return None
    length = max(0, min(128, int(prefix_length)))
    return ipaddress.IPv6Network((address, length), strict=False)


def aggregation_key(source_ip: str, prefix_length: int = DEFAULT_AGGREGATE_PREFIX_LENGTH) -> str:
    """The key the volume and scan detectors count a source under.

    IPv4 sources are their own key, exactly as before. A public IPv6 source
    is counted by its prefix_length prefix ("2001:db8:1:2::/64"), since one
    attacker usually controls a whole /64 and can rotate through billions
    of addresses in it. Non-public IPv6 sources (link-local, unique local)
    stay individual: those hosts are on the monitored network and can't be
    rotated in from outside. A prefix_length of 128 turns aggregation off.
    """
    if ":" not in source_ip:
        return source_ip
    address = parse_address(source_ip)
    if address is None:
        return source_ip
    if address.version == 4 or prefix_length >= 128 or not is_public_address(address):
        return str(address)
    return str(ipaddress.IPv6Network((address, max(1, int(prefix_length))), strict=False))


def format_endpoint(address: object, port: Optional[int]) -> str:
    """"10.0.0.5:22", or "[2001:db8::5]:22" for IPv6 so the port can't be
    mistaken for part of the address. Without a port, just the address."""
    text = canonical_or_raw(address)
    if port is None:
        return text
    if is_ipv6(text):
        return f"[{text}]:{port}"
    return f"{text}:{port}"


def filename_safe(value: object) -> str:
    """An address as file name text: canonical form with every ":" (invalid
    in Windows file names) replaced by "-", one for one, so two different
    IPv6 addresses never share a name ("2001:db8::1" -> "2001-db8--1").
    IPv4 addresses are unchanged."""
    return canonical_or_raw(value).replace(":", "-")


def parse_network(value: object) -> Optional[IPNetwork]:
    """An exact address or CIDR range (whitelist entries, ignore lists) as a
    network, or None if it isn't one. A zone ID is dropped and an
    IPv4-mapped range becomes the IPv4 range it covers, the same way
    parse_address treats addresses. Host bits are allowed (10.0.0.5/24 is
    10.0.0.0/24)."""
    if value is None or isinstance(value, bool):
        return None
    text = str(value).strip()
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        # "fe80::1%eth0/64": ip_network won't take a zone together with a
        # prefix, so parse the two halves on their own
        address_text, slash, prefix_text = text.partition("/")
        address = _parse_raw(address_text)
        if address is None or (slash and not prefix_text.isdigit()):
            return None
        length = int(prefix_text) if slash else address.max_prefixlen
        try:
            network = ipaddress.ip_network((address, length), strict=False)
        except ValueError:
            return None
    if isinstance(network, ipaddress.IPv6Network):
        network = ipaddress.IPv6Network((int(network.network_address), network.prefixlen))
        if network.prefixlen >= 96 and network.subnet_of(_IPV4_MAPPED_NETWORK):
            return ipaddress.IPv4Network(
                (int(network.network_address) & 0xFFFFFFFF, network.prefixlen - 96)
            )
    return network


def parse_networks(entries: Optional[Iterable[object]], setting: str = "") -> List[IPNetwork]:
    """Every valid entry as a network (see parse_network). Invalid entries
    are skipped with a warning naming `setting`, so one typo in a list
    can't stop NetSentry from starting."""
    networks: List[IPNetwork] = []
    for entry in entries or []:
        network = parse_network(entry)
        if network is None:
            logger.warning("Ignoring invalid address or range %r%s", entry, f" in {setting}" if setting else "")
            continue
        networks.append(network)
    return networks


def in_networks(value: object, networks: Sequence[IPNetwork]) -> bool:
    """True if value is an address inside one of networks. Only like is
    compared with like: an IPv4 entry never matches an IPv6 address, and an
    IPv4-mapped address matches IPv4 entries as the IPv4 address it is."""
    if not networks:
        return False
    address = parse_address(value)
    if address is None:
        return False
    return any(address.version == network.version and address in network for network in networks)
