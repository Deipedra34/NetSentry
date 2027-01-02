"""Automatic firewall blocking for source IPs behind critical events.

AutoBlocker applies an OS-level firewall rule (netsh on Windows, iptables on
Linux) the moment a critical event fires, and tracks the block in the
`blocked_ips` table so it survives a restart and can be lifted again once it
expires. Mirrors the disabled-by-default, best-effort pattern already used
by NotificationDispatcher and PcapExporter -- a missing binary, insufficient
privileges, or an unsupported OS must never take down packet capture, it
just logs a warning and moves on.

dry_run defaults to true (see src/config.py AutoBlockConfig) so nobody
accidentally locks themselves out of their own network the first time they
flip auto_block.enabled -- in dry_run mode this module never calls
subprocess at all, it only logs what it would have run.

Two hard safety rules apply regardless of config, checked before anything
else: a whitelisted IP is never blocked, and neither is a private/local one
(loopback, RFC1918, link-local) even if an event somehow names one as its
source.

The firewall commands themselves (build_block_command, build_unblock_command,
run_firewall_command) are module-level so manual blocking
(src/block_management.py) goes through exactly the same code path.
"""

from __future__ import annotations

import ipaddress
import logging
import platform
import re
import subprocess
import time
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, List, Optional

from src.addresses import (
    IPNetwork,
    aggregation_prefix,
    in_networks,
    is_private_address,
    parse_address,
    parse_networks,
)
from src.config import Config
from src.database import BlockedIP, Database, Event
from src.notifications import EVENT_SEVERITY, SEVERITY_LEVELS

if TYPE_CHECKING:  # block_management imports this module
    from src.block_management import ProtectedAddresses

logger = logging.getLogger("netsentry.auto_block")

# never a reason to block, whatever min_severity says: a device nobody knows
# yet has done nothing wrong, and a flood of made-up MACs names no source
NEVER_BLOCK_TYPES = frozenset({"NEW_DEVICE", "MAC_FLOODING"})

# ipv6.block_prefix never blocks a range wider than this (the same limit
# manual blocks have, block_management.MIN_IPV6_PREFIX)
MIN_BLOCK_PREFIX_LENGTH = 48

# how often (seconds) maybe_check_expired actually hits the db, even though
# it's called on every packet -- no need to check for expired blocks more
# than once a minute
_EXPIRY_CHECK_INTERVAL = 60.0

RULE_PREFIX = "NetSentry_Block_"
_RULE_PREFIX = RULE_PREFIX
# what a stored rule identifier must look like before it's put in a command
_RULE_IDENTIFIER = re.compile(re.escape(RULE_PREFIX) + r"[0-9A-Fa-f.:]+(/[0-9]{1,3})?")


def normalize_target(target: str) -> str:
    """target (an IP address or CIDR range) as ipaddress prints it -- the
    only form ever put into a firewall command. Raises ValueError for
    anything that isn't a valid address or range, so raw input can never
    reach a command line."""
    network = ipaddress.ip_network(str(target).strip(), strict=False)
    if network.prefixlen == network.max_prefixlen:
        return str(network.network_address)
    return str(network)


def rule_identifier_for(target: str) -> str:
    """The firewall rule name for a block on target, e.g.
    "NetSentry_Block_45.33.1.1" -- stored with the block so the same rule
    can be removed again later."""
    return RULE_PREFIX + normalize_target(target)


def _linux_tool(target: str) -> str:
    """iptables only handles IPv4; IPv6 rules live in ip6tables."""
    return "ip6tables" if ipaddress.ip_network(target, strict=False).version == 6 else "iptables"


def build_block_command(target: str) -> Optional[List[str]]:
    """The command (an argument list, never a shell string) that blocks
    inbound traffic from target on this OS, or None on an unsupported OS.
    Raises ValueError if target isn't a valid address or range."""
    target = normalize_target(target)
    system = platform.system()
    if system == "Windows":
        return [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={RULE_PREFIX}{target}", "dir=in", "action=block", f"remoteip={target}",
        ]
    if system == "Linux":
        return [_linux_tool(target), "-A", "INPUT", "-s", target, "-j", "DROP"]
    return None


def build_unblock_command(target: str, rule_identifier: Optional[str] = None) -> Optional[List[str]]:
    """The command that removes the block on target, or None on an
    unsupported OS. On Windows the rule is deleted by the stored
    rule_identifier (its name); iptables rules have no names, so on Linux
    it's the same match as the block command. Raises ValueError if target
    or the stored rule_identifier don't look like what NetSentry writes."""
    target = normalize_target(target)
    rule = rule_identifier or rule_identifier_for(target)
    if not _RULE_IDENTIFIER.fullmatch(rule):
        raise ValueError(f"unexpected firewall rule identifier {rule!r}")
    system = platform.system()
    if system == "Windows":
        return ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule}"]
    if system == "Linux":
        return [_linux_tool(target), "-D", "INPUT", "-s", target, "-j", "DROP"]
    return None


def run_firewall_command(command: List[str]) -> Optional[str]:
    """Runs a firewall command (as an argument list, no shell). Returns None
    on success, or a short description of what went wrong. Never raises --
    a missing binary, insufficient privileges, or any other subprocess
    failure is logged as a warning and handed back to the caller."""
    try:
        subprocess.run(command, check=True, capture_output=True, text=True, timeout=10)
    except Exception as exc:  # noqa: BLE001 - a bad/missing firewall tool must not take down the engine
        logger.warning("Firewall command failed (%s): %s", " ".join(command), exc)
        detail = getattr(exc, "stderr", None) or getattr(exc, "stdout", None)
        return f"{exc} -- {str(detail).strip()}" if detail and str(detail).strip() else str(exc)
    return None


def _parse_whitelist(entries: List[str]) -> List[IPNetwork]:
    """Same as engine._parse_whitelist -- exact IPs or CIDR ranges, IPv4
    and IPv6 mixed, parsed by src/addresses.py (invalid entries skipped)."""
    return parse_networks(entries, "whitelist")


def _is_private_or_local(ip_str: str) -> bool:
    """True for loopback/RFC1918/link-local addresses, and for IPv6 also
    unique local, multicast and unspecified ones -- these never get
    blocked, even if an event somehow names one as its source (unparseable
    input is treated as private too, so we fail closed rather than acting on
    garbage). The shared definition from src/addresses.py."""
    return is_private_address(ip_str)


class AutoBlocker:
    """Applies/removes OS firewall rules for source IPs behind critical
    events, and tracks them in the `blocked_ips` table.

    maybe_block() should be called once per event the engine raises (right
    alongside NotificationDispatcher.notify() / PcapExporter.export()).
    maybe_check_expired() should be called once per packet, like
    PcapExporter.add_packet() -- it's cheap (a no-op most calls) since it
    only actually hits the database once every _EXPIRY_CHECK_INTERVAL
    seconds.
    """

    def __init__(
        self,
        config: Config,
        database: Database,
        whitelist: Optional[List[str]] = None,
        protected: Optional[ProtectedAddresses] = None,
    ) -> None:
        self.config = config
        self.database = database
        self._whitelist_networks = _parse_whitelist(whitelist or [])
        self._last_expiry_check = 0.0
        # this machine's own addresses and gateway(s), looked up the first
        # time an IPv6 source is about to be blocked (tests pass their own)
        self._protected = protected

    def _protected_addresses(self) -> ProtectedAddresses:
        from src.block_management import ProtectedAddresses, _local_protected_addresses

        if self._protected is None:
            try:
                self._protected = _local_protected_addresses()
            except Exception:  # noqa: BLE001 - fail closed below, never crash the engine
                logger.warning("Could not read this machine's addresses for the IPv6 block rules", exc_info=True)
                return ProtectedAddresses()
        return self._protected

    def block_target(self, source_ip: str) -> str:
        """What a block on source_ip covers: the address itself, or with
        ipv6.block_prefix its aggregation prefix -- only for a public IPv6
        address, and only when that prefix is /48 or longer."""
        ipv6 = self.config.ipv6
        address = parse_address(source_ip)
        if address is None or address.version != 6:
            return source_ip
        if ipv6.block_prefix and MIN_BLOCK_PREFIX_LENGTH <= ipv6.aggregate_prefix_length < 128:
            prefix = aggregation_prefix(address, ipv6.aggregate_prefix_length)
            if prefix is not None:
                return str(prefix)
        return str(address)

    def _ipv6_refusal(self, target: str) -> Optional[str]:
        """Why target (an IPv6 address or prefix) must not be blocked, or
        None: the never-block rules manual blocks follow (loopback,
        unspecified, multicast, link-local, unique local and other
        non-public addresses, the whitelist, this machine's own addresses and
        its gateway), applied to a prefix as a whole."""
        from src.block_management import BlockRefused, check_blockable

        network = ipaddress.ip_network(target, strict=False)
        try:
            check_blockable(network, self._whitelist_networks, self._protected_addresses())
        except BlockRefused as exc:
            return str(exc)
        return None

    def _is_whitelisted(self, source_ip: str) -> bool:
        """True if source_ip matches an exact IP or falls inside a CIDR
        range from the whitelist. Checked independently of whatever
        filtering the engine already did on the *packet's* source IP,
        since an event's source_ip isn't always the same address (e.g.
        TrafficAnomalyDetector reports whichever IP was busiest in the
        window, not necessarily the packet that closed it) -- so this is a
        hard rule, not just relying on the engine having filtered upstream."""
        return in_networks(source_ip, self._whitelist_networks)

    def maybe_block(self, event: Event) -> None:
        """Applies a firewall block for event.source_ip if auto_block is
        enabled, the event is critical enough (min_severity), the IP isn't
        whitelisted or private/local, and it isn't already blocked. Never
        raises -- subprocess/db failures are logged as warnings."""
        if not self.config.auto_block.enabled or event.event_type in NEVER_BLOCK_TYPES:
            return
        if not self._meets_min_severity(event.event_type, event.severity):
            return
        if self._is_whitelisted(event.source_ip):
            logger.debug("Not auto-blocking whitelisted source IP %s", event.source_ip)
            return
        if _is_private_or_local(event.source_ip):
            logger.debug("Not auto-blocking private/local source IP %s", event.source_ip)
            return
        target = self.block_target(event.source_ip)
        if ":" in target:  # IPv6: the full never-block rules, as for a manual block
            refusal = self._ipv6_refusal(target)
            if refusal is not None:
                logger.info("Not auto-blocking %s: %s", target, refusal)
                return
        if self.database.get_active_block(target) is not None:
            logger.debug("Source IP %s is already blocked, skipping", target)
            return

        self._apply_block(event, target)

    def maybe_check_expired(self, now: Optional[float] = None) -> None:
        """Called on every packet; actually checks for and lifts expired
        blocks at most once per _EXPIRY_CHECK_INTERVAL seconds so we're not
        hitting the database on every single packet."""
        current = now if now is not None else time.time()
        if current - self._last_expiry_check < _EXPIRY_CHECK_INTERVAL:
            return
        self._last_expiry_check = current
        self._unblock_expired()

    def _meets_min_severity(self, event_type: str, severity: Optional[str] = None) -> bool:
        """event_type's level (or a plugin event's own severity) reaches
        auto_block.min_severity. A plugin's events only qualify when the
        plugin is configured with allow_auto_block: true -- the never-block
        rules in maybe_block() apply to them all the same."""
        if event_type.startswith("plugin_"):
            from src.plugins import registry

            plugin_type = registry.lookup(event_type)
            if plugin_type is None or not plugin_type.auto_block:
                return False
            level = severity if severity in SEVERITY_LEVELS else plugin_type.default_severity
        elif event_type in EVENT_SEVERITY:
            level = EVENT_SEVERITY[event_type]
        else:
            return False
        min_severity = self.config.auto_block.min_severity
        if min_severity not in SEVERITY_LEVELS:
            logger.warning(
                "auto_block.min_severity=%r is not a recognized level %s; skipping block",
                min_severity, SEVERITY_LEVELS,
            )
            return False
        return SEVERITY_LEVELS.index(level) >= SEVERITY_LEVELS.index(min_severity)

    def _apply_block(self, event: Event, target: Optional[str] = None) -> None:
        ip = target or event.source_ip
        command = self._build_block_command(ip)
        if command is None:
            logger.warning(
                "Unsupported OS %s; skipping auto-block for %s", platform.system(), ip
            )
            return

        logger.info("Firewall block command for %s [%s]: %s", ip, event.event_type, " ".join(command))

        if self.config.auto_block.dry_run:
            logger.info(
                "auto_block.dry_run is enabled -- NOT applying firewall block for %s "
                "(would have run: %s)", ip, " ".join(command),
            )
            return

        if not self._run_command(command):
            return

        duration = self.config.auto_block.block_duration_minutes
        expires_at = (
            datetime.now(timezone.utc) + timedelta(minutes=duration) if duration else None
        )
        blocked = BlockedIP(
            source_ip=ip,
            event_type=event.event_type,
            rule_identifier=rule_identifier_for(ip),
            expires_at=expires_at,
        )
        self.database.add_blocked_ip(blocked)
        logger.warning(
            "Blocked source IP %s at the firewall (event=%s, expires=%s)",
            ip, event.event_type, expires_at.isoformat() if expires_at else "never",
        )

    def _unblock_expired(self) -> None:
        for blocked in self.database.get_expired_blocks():
            self._remove_block(blocked)

    def _remove_block(self, blocked: BlockedIP) -> None:
        if blocked.dry_run:
            # recorded while dry_run was on (a manual block): its rule was
            # never applied, so there's nothing to remove at the firewall
            self.database.move_block_to_history(blocked, "expired", "auto")
            logger.info("Expired dry-run block on %s removed (it was never applied)", blocked.source_ip)
            return
        try:
            command = build_unblock_command(blocked.source_ip, blocked.rule_identifier)
        except ValueError as exc:
            logger.warning("Cannot remove the firewall rule for %s, leaving it tracked: %s", blocked.source_ip, exc)
            return
        if command is None:
            logger.warning(
                "Unsupported OS %s; cannot remove firewall rule for %s, leaving it tracked",
                platform.system(), blocked.source_ip,
            )
            return

        logger.info("Firewall unblock command for %s: %s", blocked.source_ip, " ".join(command))

        if self.config.auto_block.dry_run:
            logger.info(
                "auto_block.dry_run is enabled -- NOT removing firewall block for %s "
                "(would have run: %s)", blocked.source_ip, " ".join(command),
            )
            self.database.move_block_to_history(blocked, "expired", "auto")
            return

        if not self._run_command(command):
            return

        self.database.move_block_to_history(blocked, "expired", "auto")
        logger.info("Unblocked expired source IP %s", blocked.source_ip)

    @staticmethod
    def _run_command(command: List[str]) -> bool:
        """Runs a firewall command, returns True on success (see
        run_firewall_command)."""
        return run_firewall_command(command) is None

    @staticmethod
    def _build_block_command(ip: str) -> Optional[List[str]]:
        return build_block_command(ip)
