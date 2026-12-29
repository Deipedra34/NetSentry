"""Safety belts for benchmark runs.

guard_network() replaces socket.socket for the duration of a run with a
subclass that refuses raw sockets and any address other than loopback,
so a benchmark that accidentally reached for the network fails loudly
instead of sending anything. The suite never constructs the auto-blocker
or a real notifier in the first place; this is the second line.
"""

from __future__ import annotations

import ipaddress
import socket
from contextlib import contextmanager
from typing import Any, Iterator


class NetworkRefused(RuntimeError):
    """A benchmark tried to use the network."""


def _is_loopback(address: Any) -> bool:
    host = address[0] if isinstance(address, tuple) and address else address
    if isinstance(host, str) and host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(str(host).split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def _is_route_query(family: int, proto: int) -> bool:
    """A Linux NETLINK_ROUTE socket: it only talks to the local kernel
    about interfaces and routes, never to a network. Importing Scapy opens
    one, and its type is SOCK_RAW."""
    netlink = getattr(socket, "AF_NETLINK", None)
    return netlink is not None and family == netlink and proto == getattr(socket, "NETLINK_ROUTE", 0)


class _GuardedSocket(socket.socket):
    def __init__(self, family: int = -1, type: int = -1, proto: int = -1, fileno: Any = None) -> None:
        if _is_route_query(family, proto):
            super().__init__(family, type, proto, fileno)
            return
        if type != -1 and (type & getattr(socket, "SOCK_RAW", 3)) == getattr(socket, "SOCK_RAW", 3):
            raise NetworkRefused("benchmarks never open raw sockets")
        if family == getattr(socket, "AF_PACKET", object()):
            raise NetworkRefused("benchmarks never open packet sockets")
        super().__init__(family, type, proto, fileno)

    def _check(self, address: Any) -> None:
        if self.family in (socket.AF_INET, socket.AF_INET6) and not _is_loopback(address):
            raise NetworkRefused(f"benchmarks only use loopback addresses, not {address!r}")

    def connect(self, address: Any) -> None:
        self._check(address)
        super().connect(address)

    def connect_ex(self, address: Any) -> int:
        self._check(address)
        return super().connect_ex(address)

    def bind(self, address: Any) -> None:
        self._check(address)
        super().bind(address)

    def sendto(self, data: Any, *args: Any) -> int:
        self._check(args[-1])
        return super().sendto(data, *args)


@contextmanager
def guard_network() -> Iterator[None]:
    """While active, sockets refuse raw access and non-loopback addresses."""
    original = socket.socket
    socket.socket = _GuardedSocket  # type: ignore[misc]
    try:
        yield
    finally:
        socket.socket = original  # type: ignore[misc]
