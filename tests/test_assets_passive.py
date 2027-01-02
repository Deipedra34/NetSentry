"""The inventory never sends anything: its source has no way to, and a
full run works with every way of sending broken."""

from __future__ import annotations

import ast
import inspect
import socket
import subprocess
from pathlib import Path
from typing import Any, Iterator, List, Set

import pytest

scapy_all = pytest.importorskip("scapy.all")

from scapy.layers.dhcp import BOOTP, DHCP  # noqa: E402
from scapy.layers.dns import DNS, DNSQR  # noqa: E402
from scapy.layers.inet import IP, TCP, UDP  # noqa: E402
from scapy.layers.inet6 import ICMPv6ND_NS, ICMPv6NDOptSrcLLAddr, IPv6  # noqa: E402
from scapy.layers.l2 import ARP, Ether  # noqa: E402

from src import sniffer  # noqa: E402
from src.assets import store  # noqa: E402
from src.assets.service import AssetService  # noqa: E402
from src.config import AssetsConfig, Config  # noqa: E402
from src.database import Database  # noqa: E402
from src.engine import DetectionEngine  # noqa: E402
from src.web import create_app  # noqa: E402
from tests.assets_helpers import ALICE, ROUTER, START, lookup  # noqa: E402

ASSETS = Path(__file__).parent.parent / "src" / "assets"
# the one module that may use the network, and only for --update-oui
UPDATER = "oui_update.py"
FORBIDDEN_MODULES = {
    "socket", "ssl", "subprocess", "urllib", "http", "requests", "scapy", "asyncio", "smtplib", "ftplib", "telnetlib",
    "ctypes", "multiprocessing", "pty", "importlib",
}
FORBIDDEN_NAMES = {
    "send", "sendp", "sendto", "sendall", "sendmsg", "sr", "sr1", "srp", "srp1", "srloop", "arping", "traceroute",
    "getmacbyip", "gethostbyname", "gethostbyname_ex", "gethostbyaddr", "getaddrinfo", "getnameinfo", "getfqdn",
    "create_connection", "urlopen", "urlretrieve", "Popen", "system", "popen", "spawnl", "spawnv", "execv", "execvp",
    "check_output", "check_call", "__import__", "eval", "exec",
}


def problems(source: str) -> Set[str]:
    """Every forbidden import, name or attribute in the source."""
    found: Set[str] = set()
    for node in ast.walk(ast.parse(source)):
        modules: List[str] = []
        if isinstance(node, ast.Import):
            modules = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            modules = [node.module or ""]
            found |= {alias.name for alias in node.names} & FORBIDDEN_NAMES
        elif isinstance(node, ast.Name):
            found |= {node.id} & FORBIDDEN_NAMES
        elif isinstance(node, ast.Attribute):
            found |= {node.attr} & FORBIDDEN_NAMES
        found |= {module.split(".")[0] for module in modules} & FORBIDDEN_MODULES
    return found


def test_the_scan_finds_what_it_looks_for() -> None:
    assert problems("import socket\nfrom scapy.all import sr1 as x\nos.system('arp -a')\nsendp(p)") == {
        "socket", "scapy", "sr1", "system", "sendp",
    }


@pytest.mark.parametrize("path", sorted(ASSETS.glob("*.py")), ids=lambda path: path.name)
def test_no_module_can_send(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    if path.name == UPDATER:
        assert problems(source) == {"ssl", "urllib"}
        return
    assert problems(source) == set()
    assert "oui_update" not in source or path.name in ("__init__.py", "cli.py")


def test_reading_an_interfaces_networks_only_reads() -> None:
    source = inspect.getsource(sniffer.interface_info) + inspect.getsource(sniffer._add_network)
    assert problems(source) == {"scapy"}  # its routing tables


@pytest.fixture()
def no_sending(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def refuse(*args: Any, **_kwargs: Any) -> None:
        raise AssertionError(f"something tried to use the network: {args!r}")

    for name in ("send", "sendp", "sr", "sr1", "srp", "srp1", "arping", "getmacbyip"):
        monkeypatch.setattr(scapy_all, name, refuse)
    for name in ("connect", "connect_ex", "send", "sendall", "sendto", "sendmsg", "bind"):
        monkeypatch.setattr(socket.socket, name, refuse, raising=False)
    for name in ("getaddrinfo", "gethostbyname", "gethostbyaddr", "getnameinfo", "create_connection", "getfqdn"):
        monkeypatch.setattr(socket, name, refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    yield


def frames() -> List[bytes]:
    """A bit of everything the inventory reads."""
    router, alice = Ether(src=ROUTER, dst=ALICE), Ether(src=ALICE, dst=ROUTER)
    syn = [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (1, 0)), ("NOP", None), ("WScale", 7)]
    lease = BOOTP(op=2, chaddr=bytes.fromhex(ALICE.replace(":", "")), yiaddr="192.0.2.10")
    return [bytes(frame) for frame in (
        router / ARP(op=2, hwsrc=ROUTER, psrc="192.0.2.1", hwdst=ALICE, pdst="192.0.2.10"),
        alice / IP(src="192.0.2.10", dst="198.51.100.1", ttl=64) / TCP(flags="S", window=64240, options=syn),
        alice / IP(src="192.0.2.10", dst="192.0.2.1") / TCP(flags="SA", sport=22),
        router / IP(src="192.0.2.1", dst="192.0.2.10") / UDP(sport=67, dport=68) / lease
        / DHCP(options=[("message-type", "ack"), ("server_id", "192.0.2.1"), "end"]),
        router / IP(src="192.0.2.1", dst="192.0.2.10") / UDP(sport=53, dport=5000)
        / DNS(qr=1, qd=DNSQR(qname="example.com")),
        alice / IPv6(src="2001:db8:1::10", dst="ff02::1:ff00:1") / ICMPv6ND_NS(tgt="2001:db8:1::1")
        / ICMPv6NDOptSrcLLAddr(lladdr=ALICE),
    )]


def test_a_full_run_sends_nothing(no_sending: None) -> None:
    captured = frames()
    with Database(":memory:") as database:
        settings = AssetsConfig(learning_hours=0, oui_paths=[], collect_hostnames=True, flush_interval_seconds=1)
        service = AssetService(database, Config(assets=settings), lambda: START, lookup)
        engine = DetectionEngine(database, [], assets=service)
        for number, data in enumerate(captured):
            packet = sniffer.parse_packet(sniffer.decode_frame(data, START + number))
            assert packet is not None
            packet.interface = "eth0"
            engine.handle_packet(packet)
        sniffer.interface_info()
        service.close()
        with database.transaction() as conn:
            router, alice = store.load_assets(conn)
        assert router.roles == ["dhcp_server", "dns_server"]
        assert {ip: address.source for ip, address in alice.addresses.items()} == {
            "192.0.2.10": "dhcp", "2001:db8:1::10": "ndp",
        }
        assert alice.os_hint == "Linux or Android" and ("tcp", 22) in alice.services
        assert engine.event_count == 2
        client = create_app(database, assets_config=settings).test_client()
        for path in ("/devices", "/api/devices", "/api/devices/1", "/api/devices.csv", "/api/events"):
            assert client.get(path).status_code == 200
