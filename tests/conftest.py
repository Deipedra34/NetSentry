"""Shared pytest fixtures and helpers for the NetSentry test suite."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Iterator, Optional
from unittest.mock import patch

import pytest

# Allow `import src...` when tests are run from the project root without
# installing the package.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.database import Database  # noqa: E402
from src.packet_info import PacketInfo  # noqa: E402


def make_packet(
    timestamp: float,
    src_ip: Optional[str] = "10.0.0.1",
    dst_ip: Optional[str] = "10.0.0.2",
    protocol: Optional[str] = "TCP",
    src_port: Optional[int] = 12345,
    dst_port: Optional[int] = 80,
    tcp_flags: Optional[str] = "S",
    icmp_type: Optional[int] = None,
    icmp_code: Optional[int] = None,
    dhcp_message_type: Optional[str] = None,
    dhcp_chaddr: Optional[str] = None,
    dhcp_server_id: Optional[str] = None,
    src_mac: Optional[str] = "aa:aa:aa:aa:aa:aa",
    dst_mac: Optional[str] = "bb:bb:bb:bb:bb:bb",
    is_arp: bool = False,
    arp_op: Optional[int] = None,
    length: int = 60,
) -> PacketInfo:
    """Build a :class:`PacketInfo` for tests without touching Scapy at all."""
    return PacketInfo(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_mac=src_mac,
        dst_mac=dst_mac,
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags=tcp_flags,
        icmp_type=icmp_type,
        icmp_code=icmp_code,
        dhcp_message_type=dhcp_message_type,
        dhcp_chaddr=dhcp_chaddr,
        dhcp_server_id=dhcp_server_id,
        is_arp=is_arp,
        arp_op=arp_op,
        length=length,
    )


@pytest.fixture()
def in_memory_db() -> Iterator[Database]:
    """An ephemeral in-memory SQLite database for tests."""
    db = Database(":memory:")
    yield db
    db.close()


@pytest.fixture()
def firewall_os() -> Iterator[None]:
    """Act as on Linux, one of the two systems NetSentry builds firewall
    commands for, so a blocking test gets the same result on macOS (where
    blocking isn't supported) as on Linux and Windows. A test that patches
    platform.system itself still decides."""
    with patch("src.auto_block.platform.system", return_value="Linux"):
        yield


# GitHub Actions turns "::error ...::" lines into annotations, shown on the run
# summary and in a pull request's diff without opening the raw log.
_ANNOTATION_TAIL_LINES = 40
_ANNOTATION_MAX_CHARS = 4000


def _escape_annotation(text: str, *, prop: bool = False) -> str:
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    if prop:
        text = text.replace(":", "%3A").replace(",", "%2C")
    return text


def pytest_terminal_summary(terminalreporter: Any) -> None:
    """Under GitHub Actions, annotate every failed or erroring test with the
    end of its traceback."""
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return
    for outcome in ("failed", "error"):
        for report in terminalreporter.stats.get(outcome, []):
            location = getattr(report, "location", None)
            path = location[0] if location else str(getattr(report, "fspath", ""))
            line = location[1] + 1 if location and location[1] is not None else 1
            tail = "\n".join(report.longreprtext.splitlines()[-_ANNOTATION_TAIL_LINES:])
            message = tail[-_ANNOTATION_MAX_CHARS:]
            title = f"{outcome}: {report.nodeid}"
            terminalreporter.write_line(
                f"::error file={_escape_annotation(path.replace(os.sep, '/'), prop=True)},line={line},"
                f"title={_escape_annotation(title, prop=True)}::{_escape_annotation(message)}"
            )
