"""Automatic blocking of IPv6 sources: ip6tables and netsh commands, the
never-block rules, and ipv6.block_prefix. Firewall commands are mocked;
nothing is ever run."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterator, List, Optional
from unittest.mock import MagicMock, patch

import pytest

from src.auto_block import AutoBlocker, build_block_command, build_unblock_command
from src.block_management import ProtectedAddresses
from src.config import Config
from src.database import Database, Event

SOURCE = "2606:4700:10:20::9"
OWN = ProtectedAddresses.from_strings(["2606:4700:aaaa::5"], ["2606:4700:aaaa::1"])


def _event(source_ip: str = SOURCE) -> Event:
    return Event(
        event_type="SYN_FLOOD",
        source_ip=source_ip,
        details="synthetic",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )


def _config(block_prefix: bool = False, prefix_length: int = 64, dry_run: bool = False) -> Config:
    config = Config()
    config.auto_block.enabled = True
    config.auto_block.dry_run = dry_run
    config.ipv6.block_prefix = block_prefix
    config.ipv6.aggregate_prefix_length = prefix_length
    return config


@pytest.fixture
def linux_run() -> Iterator[MagicMock]:
    with patch("src.auto_block.platform.system", return_value="Linux"), \
            patch("src.auto_block.subprocess.run") as run:
        run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        yield run


def _block(
    database: Database,
    source_ip: str = SOURCE,
    whitelist: Optional[List[str]] = None,
    **config: object,
) -> AutoBlocker:
    blocker = AutoBlocker(_config(**config), database, whitelist=whitelist, protected=OWN)  # type: ignore[arg-type]
    blocker.maybe_block(_event(source_ip))
    return blocker


def test_linux_uses_ip6tables_for_ipv6() -> None:
    with patch("src.auto_block.platform.system", return_value="Linux"):
        assert build_block_command(SOURCE) == ["ip6tables", "-A", "INPUT", "-s", SOURCE, "-j", "DROP"]
        assert build_block_command("2606:4700:10:20::/64")[0] == "ip6tables"  # type: ignore[index]
        assert build_unblock_command(SOURCE)[0] == "ip6tables"  # type: ignore[index]


def test_windows_netsh_takes_the_ipv6_address_as_remoteip() -> None:
    with patch("src.auto_block.platform.system", return_value="Windows"):
        command = build_block_command("2606:4700:0010:0020:0000::9")
    assert command is not None
    assert f"remoteip={SOURCE}" in command
    assert f"name=NetSentry_Block_{SOURCE}" in command


def test_public_ipv6_source_is_blocked(in_memory_db: Database, linux_run: MagicMock) -> None:
    _block(in_memory_db)
    assert linux_run.call_args[0][0] == ["ip6tables", "-A", "INPUT", "-s", SOURCE, "-j", "DROP"]
    assert [block.source_ip for block in in_memory_db.get_blocked_ips()] == [SOURCE]


def test_block_prefix_blocks_the_aggregation_prefix(in_memory_db: Database, linux_run: MagicMock) -> None:
    _block(in_memory_db, block_prefix=True)
    assert linux_run.call_args[0][0][4] == "2606:4700:10:20::/64"
    assert [block.source_ip for block in in_memory_db.get_blocked_ips()] == ["2606:4700:10:20::/64"]


def test_block_prefix_never_goes_wider_than_48(in_memory_db: Database, linux_run: MagicMock) -> None:
    _block(in_memory_db, block_prefix=True, prefix_length=32)
    assert linux_run.call_args[0][0][4] == SOURCE


def test_block_prefix_48_is_allowed(in_memory_db: Database, linux_run: MagicMock) -> None:
    _block(in_memory_db, block_prefix=True, prefix_length=48)
    assert linux_run.call_args[0][0][4] == "2606:4700:10::/48"


def test_block_prefix_is_off_by_default() -> None:
    assert Config().ipv6.block_prefix is False


def test_block_prefix_does_not_change_ipv4(in_memory_db: Database, linux_run: MagicMock) -> None:
    _block(in_memory_db, "45.33.12.9", block_prefix=True)
    assert linux_run.call_args[0][0] == ["iptables", "-A", "INPUT", "-s", "45.33.12.9", "-j", "DROP"]


@pytest.mark.parametrize(
    "source_ip",
    ["::1", "::", "ff02::1", "fe80::1", "fe80::1%eth0", "fd12:3456::1", "2001:db8::1", "2606:4700:aaaa::5",
     "2606:4700:aaaa::1"],
)
def test_never_blocked_ipv6_sources(in_memory_db: Database, linux_run: MagicMock, source_ip: str) -> None:
    _block(in_memory_db, source_ip)
    linux_run.assert_not_called()
    assert in_memory_db.get_blocked_ips() == []


def test_prefix_containing_this_machine_is_not_blocked(in_memory_db: Database, linux_run: MagicMock) -> None:
    _block(in_memory_db, "2606:4700:aaaa::77", block_prefix=True)
    linux_run.assert_not_called()


def test_prefix_containing_a_whitelist_entry_is_not_blocked(in_memory_db: Database, linux_run: MagicMock) -> None:
    _block(in_memory_db, whitelist=["2606:4700:10:20::1"], block_prefix=True)
    linux_run.assert_not_called()


def test_whitelisted_ipv6_prefix_covers_the_source(in_memory_db: Database, linux_run: MagicMock) -> None:
    _block(in_memory_db, whitelist=["2606:4700::/32"])
    linux_run.assert_not_called()


def test_ipv4_whitelist_never_matches_ipv6(in_memory_db: Database, linux_run: MagicMock) -> None:
    _block(in_memory_db, whitelist=["0.0.0.0/0"])
    assert linux_run.call_count == 1


def test_already_blocked_prefix_is_not_blocked_again(in_memory_db: Database, linux_run: MagicMock) -> None:
    blocker = _block(in_memory_db, block_prefix=True)
    blocker.maybe_block(_event("2606:4700:10:20::abc"))
    assert linux_run.call_count == 1


def test_dry_run_never_runs_a_command(in_memory_db: Database, linux_run: MagicMock) -> None:
    _block(in_memory_db, dry_run=True)
    linux_run.assert_not_called()
    assert in_memory_db.get_blocked_ips() == []


def test_unreadable_local_addresses_still_leave_the_static_rules(in_memory_db: Database, linux_run: MagicMock) -> None:
    blocker = AutoBlocker(_config(), in_memory_db)
    with patch("src.block_management._local_protected_addresses", side_effect=OSError("no interfaces")):
        blocker.maybe_block(_event())
        blocker.maybe_block(_event("fe80::1"))
    assert linux_run.call_count == 1
