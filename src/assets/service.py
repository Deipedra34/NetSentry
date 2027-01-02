"""AssetService: the inventory as the detection engine runs it. Holds the
lease, feeds packets to the inventory and writes it to the database every
flush interval. Like the other once-in-a-while work of the engine it runs
on packets, so nothing happens on a silent network."""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone
from typing import Callable, List, Optional

from src.addresses import in_networks, parse_networks
from src.assets import store
from src.assets.events import new_device_event
from src.assets.inventory import Inventory
from src.assets.models import UNKNOWN, Asset
from src.assets.networks import InterfaceNetworks
from src.assets.oui import load_oui
from src.config import Config
from src.database import Database, Event
from src.incidents.lease import CorrelatorLease
from src.packet_info import InterfaceInfo, PacketInfo
from src.sniffer import interface_info

logger = logging.getLogger("netsentry.assets")

LEASE_INTERVAL = 30.0
STALE_INTERVAL = 3600.0


class AssetService:
    """Keeps the inventory of one database while it holds the lease.
    Without it (another NetSentry writes the same inventory) packets are
    left alone, and the lease is tried again from time to time."""

    def __init__(
        self,
        database: Database,
        config: Config,
        clock: Callable[[], float] = time.time,
        interfaces: Callable[[Optional[str]], InterfaceInfo] = interface_info,
    ) -> None:
        self.database = database
        self.settings = config.assets
        self.clock = clock
        self.lease = CorrelatorLease(database, name="assets", table="asset_lease")
        # several capture threads call observe()
        self._lock = threading.Lock()
        self._networks = InterfaceNetworks(self.settings.local_networks, interfaces)
        self._whitelist = parse_networks(config.whitelist)
        self._oui = load_oui(self.settings.oui_paths)
        self._inventory: Optional[Inventory] = None
        self._waiting = False
        self._next_lease = self._next_flush = self._next_stale = 0.0
        with self._lock:
            self._renew(self.clock())

    @property
    def active(self) -> bool:
        """True while this process is the one that writes the inventory."""
        return self._inventory is not None

    def observe(self, packet: PacketInfo) -> List[Event]:
        """Takes one packet in, and does whatever is due. Returns the
        events to raise, nearly always none."""
        with self._lock:
            now = self.clock()
            if now >= self._next_lease:
                self._renew(now)
            if self._inventory is None:
                return []
            self._inventory.observe(packet)
            events = self._inventory.take_floods() + [
                new_device_event(
                    asset, packet.timestamp, self.settings.new_device_severity,
                    self.settings.include_hostname_in_alerts,
                )
                for asset in self._inventory.unannounced(packet.timestamp) if self._is_news(asset)
            ]
            if now >= self._next_flush:
                self._flush(self._inventory, now)
            return events

    def _is_news(self, asset: Asset) -> bool:
        """Not for a whitelisted address, nor if someone approved or
        ignored the device while it was waiting for an address."""
        if any(in_networks(ip, self._whitelist) for ip in asset.addresses):
            return False
        with self.database.transaction() as conn:
            return store.current_state(conn, asset.segment, asset.mac) in (None, UNKNOWN)

    def _renew(self, now: float) -> None:
        self._next_lease = now + LEASE_INTERVAL
        if not self.lease.acquire(datetime.fromtimestamp(now, timezone.utc)):
            if not self._waiting:
                logger.warning("Another NetSentry keeps the device inventory of this database; this one won't")
            self._waiting, self._inventory = True, None
            return
        if self._inventory is None:
            self._waiting = False
            with self.database.transaction() as conn:
                known = store.load_assets(conn)
            self._inventory = Inventory(self.settings, self._networks, self._segment_start, self._oui, known)
            self._next_flush = now + self.settings.flush_interval_seconds

    def _segment_start(self, segment: str, now: float) -> float:
        with self.database.transaction() as conn:
            return store.start_segment(conn, segment, now)

    def _flush(self, inventory: Inventory, now: float) -> None:
        """Writes the changes, and once an hour marks stale devices. A
        database error keeps everything for the next attempt."""
        self._next_flush = now + self.settings.flush_interval_seconds
        try:
            inventory.flush(self.database)
            if now >= self._next_stale:
                self._next_stale = now + STALE_INTERVAL
                with self.database.transaction() as conn:
                    store.mark_stale(conn, now - self.settings.stale_after_days * 86400)
        except Exception:  # noqa: BLE001 - a full disk must not affect capture
            logger.exception("Could not write the device inventory; trying again later")

    def close(self) -> None:
        """Writes what is left and gives up the lease (shutdown)."""
        with self._lock:
            if self._inventory is not None:
                self._flush(self._inventory, self.clock())
                self._inventory = None
                self.lease.release()
            # a packet still on its way must not start it again
            self._next_lease = float("inf")


def build_asset_service(database: Database, config: Config) -> Optional[AssetService]:
    """The service, or None when the inventory is turned off."""
    return AssetService(database, config) if config.assets.enabled else None
