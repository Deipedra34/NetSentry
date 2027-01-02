"""Glues the detectors, database and packet stream together.

DetectionEngine is basically the middleman -- the sniffer calls it for every
packet it captures, it runs that packet past every active detector, and
whatever events come out get saved to the db and logged. Nothing fancy.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, List, Optional

from src.addresses import IPNetwork, in_networks, parse_networks
from src.auto_block import AutoBlocker
from src.config import Config
from src.database import Database, Event
from src.detectors import (
    ArpSpoofDetector,
    BeaconingDetector,
    BruteForceDetector,
    Detector,
    DHCPDetector,
    DNSTunnelDetector,
    DosDetector,
    ExfiltrationDetector,
    ICMPDetector,
    MLAnomalyDetector,
    PortScanDetector,
    TLSAnomalyDetector,
    TrafficAnomalyDetector,
)
from src.geoip import GeoIPLookup
from src.ipv6_detectors import NDPSpoofingDetector, RogueDHCPv6Detector, RogueRADetector
from src.notifications import NotificationDispatcher
from src.packet_info import PacketInfo
from src.pcap_export import PcapExporter
from src.reports.scheduler import ReportScheduler
from src.siem.dispatcher import SiemForwarder
from src.threat_intel import ThreatIntelLookup

if TYPE_CHECKING:
    from src.assets.service import AssetService
    from src.incidents.service import IncidentService
    from src.plugins.host import PluginHost

logger = logging.getLogger("netsentry.engine")

# names the CLI --detectors flag and config.yaml both use to refer to detectors
DETECTOR_NAMES = (
    "port_scan",
    "arp_spoof",
    "dos",
    "traffic_anomaly",
    "dns_tunnel",
    "tls_anomaly",
    "ml_anomaly",
    "brute_force",
    "icmp",
    "dhcp",
    "beaconing",
    "exfiltration",
    "ndp_spoofing",
    "rogue_ra",
    "rogue_dhcpv6",
)


def build_detectors(config: Config, enabled: List[str] | None = None) -> List[Detector]:
    """Builds the list of detector instances we're actually going to run.

    If enabled is None we just go by whatever's turned on in the config file
    (enabled: true/false per section). If it's given explicitly (e.g. from
    --detectors on the CLI) that overrides the config entirely -- only the
    named ones get built, config's enabled flags are ignored for those.

    Raises ValueError if you pass a name that doesn't exist.
    """
    if enabled is not None:
        unknown = set(enabled) - set(DETECTOR_NAMES)
        if unknown:
            raise ValueError(
                f"Unknown detector name(s): {sorted(unknown)}. "
                f"Valid options: {list(DETECTOR_NAMES)}"
            )

    def wants(section_name: str, section_enabled: bool) -> bool:
        if enabled is not None:
            return section_name in enabled
        return section_enabled

    detectors: List[Detector] = []

    if wants("port_scan", config.port_scan.enabled):
        detectors.append(
            PortScanDetector(
                port_threshold=config.port_scan.port_threshold,
                time_window=config.port_scan.time_window,
                cooldown=config.port_scan.cooldown,
                aggregate_prefix_length=config.ipv6.aggregate_prefix_length,
            )
        )
    if wants("arp_spoof", config.arp_spoof.enabled):
        detectors.append(ArpSpoofDetector(cooldown=config.arp_spoof.cooldown))
    if wants("dos", config.dos.enabled):
        detectors.append(
            DosDetector(
                syn_threshold=config.dos.syn_threshold,
                time_window=config.dos.time_window,
                cooldown=config.dos.cooldown,
                aggregate_prefix_length=config.ipv6.aggregate_prefix_length,
            )
        )
    if wants("traffic_anomaly", config.traffic_anomaly.enabled):
        detectors.append(
            TrafficAnomalyDetector(
                window_seconds=config.traffic_anomaly.window_seconds,
                baseline_windows=config.traffic_anomaly.baseline_windows,
                multiplier=config.traffic_anomaly.multiplier,
                min_baseline_samples=config.traffic_anomaly.min_baseline_samples,
                aggregate_prefix_length=config.ipv6.aggregate_prefix_length,
            )
        )
    if wants("dns_tunnel", config.dns_tunnel.enabled):
        detectors.append(
            DNSTunnelDetector(
                max_subdomain_length=config.dns_tunnel.max_subdomain_length,
                max_queries_per_minute=config.dns_tunnel.max_queries_per_minute,
                entropy_threshold=config.dns_tunnel.entropy_threshold,
                suspicious_query_types=config.dns_tunnel.suspicious_query_types,
                cooldown=config.dns_tunnel.cooldown,
                aggregate_prefix_length=config.ipv6.aggregate_prefix_length,
            )
        )
    if wants("tls_anomaly", config.tls_anomaly.enabled):
        detectors.append(
            TLSAnomalyDetector(
                ja3_blocklist_path=config.tls_anomaly.ja3_blocklist_path,
                flag_self_signed=config.tls_anomaly.flag_self_signed,
                flag_expired_certs=config.tls_anomaly.flag_expired_certs,
                flag_short_validity_days=config.tls_anomaly.flag_short_validity_days,
                flag_recently_issued_days=config.tls_anomaly.flag_recently_issued_days,
                cooldown=config.tls_anomaly.cooldown,
            )
        )
    if wants("ml_anomaly", config.ml_anomaly.enabled):
        detectors.append(
            MLAnomalyDetector(
                model_path=config.ml_anomaly.model_path,
                algorithm=config.ml_anomaly.algorithm,
                anomaly_score_threshold=config.ml_anomaly.anomaly_score_threshold,
                feature_window_seconds=config.ml_anomaly.feature_window_seconds,
                cooldown=config.ml_anomaly.cooldown,
                aggregate_prefix_length=config.ipv6.aggregate_prefix_length,
            )
        )
    if wants("brute_force", config.brute_force.enabled):
        # web login ports only join the monitored set when explicitly asked
        monitored_ports = dict(config.brute_force.monitored_ports)
        if config.brute_force.monitor_http:
            monitored_ports.update(config.brute_force.http_ports)
        detectors.append(
            BruteForceDetector(
                monitored_ports=monitored_ports,
                max_attempts=config.brute_force.max_attempts,
                window_seconds=config.brute_force.window_seconds,
                per_service_thresholds=config.brute_force.per_service_thresholds,
                multi_target_threshold=config.brute_force.multi_target_threshold,
                cooldown=config.brute_force.cooldown,
                aggregate_prefix_length=config.ipv6.aggregate_prefix_length,
            )
        )
    if wants("icmp", config.icmp.enabled):
        detectors.append(
            ICMPDetector(
                flood_max_packets=config.icmp.flood_max_packets,
                flood_window_seconds=config.icmp.flood_window_seconds,
                sweep_max_hosts=config.icmp.sweep_max_hosts,
                sweep_window_seconds=config.icmp.sweep_window_seconds,
                flag_large_packets=config.icmp.flag_large_packets,
                large_packet_bytes=config.icmp.large_packet_bytes,
                cooldown=config.icmp.cooldown,
                aggregate_prefix_length=config.ipv6.aggregate_prefix_length,
            )
        )
    if wants("dhcp", config.dhcp.enabled):
        detectors.append(
            DHCPDetector(
                starvation_max_clients=config.dhcp.starvation_max_clients,
                starvation_window_seconds=config.dhcp.starvation_window_seconds,
                trusted_servers=config.dhcp.trusted_servers,
                learn_trusted_server=config.dhcp.learn_trusted_server,
                learning_seconds=config.dhcp.learning_seconds,
                alert_on_multiple_servers=config.dhcp.alert_on_multiple_servers,
                server_window_seconds=config.dhcp.server_window_seconds,
                cooldown=config.dhcp.cooldown,
                whitelist=config.whitelist,
            )
        )
    if wants("beaconing", config.beaconing.enabled):
        detectors.append(
            BeaconingDetector(
                min_connections=config.beaconing.min_connections,
                observation_window_seconds=config.beaconing.observation_window_seconds,
                max_jitter_ratio=config.beaconing.max_jitter_ratio,
                min_interval_seconds=config.beaconing.min_interval_seconds,
                max_interval_seconds=config.beaconing.max_interval_seconds,
                ignore_ports=config.beaconing.ignore_ports,
                ignore_destinations=config.beaconing.ignore_destinations,
                include_internal=config.beaconing.include_internal,
                evaluate_every_seconds=config.beaconing.evaluate_every_seconds,
                cooldown=config.beaconing.cooldown,
            )
        )
    if wants("exfiltration", config.exfiltration.enabled):
        detectors.append(
            ExfiltrationDetector(
                window_seconds=config.exfiltration.window_seconds,
                max_outbound_mb=config.exfiltration.max_outbound_mb,
                max_single_destination_mb=config.exfiltration.max_single_destination_mb,
                min_out_in_ratio=config.exfiltration.min_out_in_ratio,
                min_bytes_for_ratio=config.exfiltration.min_bytes_for_ratio,
                baseline_enabled=config.exfiltration.baseline_enabled,
                baseline_multiplier=config.exfiltration.baseline_multiplier,
                baseline_min_samples=config.exfiltration.baseline_min_samples,
                ignore_destinations=config.exfiltration.ignore_destinations,
                ignore_ports=config.exfiltration.ignore_ports,
                cooldown=config.exfiltration.cooldown,
            )
        )
    # the IPv6 link-local detectors only run with ipv6.enabled, even when
    # named in --detectors
    ipv6 = config.ipv6
    if ipv6.enabled and wants("ndp_spoofing", ipv6.ndp_spoofing.enabled):
        detectors.append(
            NDPSpoofingDetector(
                max_mac_changes=ipv6.ndp_spoofing.max_mac_changes,
                window_seconds=ipv6.ndp_spoofing.window_seconds,
                max_addresses_per_mac=ipv6.ndp_spoofing.max_addresses_per_mac,
                cooldown=ipv6.ndp_spoofing.cooldown,
                whitelist=config.whitelist,
            )
        )
    if ipv6.enabled and wants("rogue_ra", ipv6.rogue_ra.enabled):
        detectors.append(
            RogueRADetector(
                trusted_routers=ipv6.rogue_ra.trusted_routers,
                learn_trusted_router=ipv6.rogue_ra.learn_trusted_router,
                learning_seconds=ipv6.rogue_ra.learning_seconds,
                ra_flood_max=ipv6.rogue_ra.ra_flood_max,
                ra_flood_window_seconds=ipv6.rogue_ra.ra_flood_window_seconds,
                cooldown=ipv6.rogue_ra.cooldown,
                whitelist=config.whitelist,
            )
        )
    if ipv6.enabled and wants("rogue_dhcpv6", ipv6.rogue_dhcpv6.enabled):
        detectors.append(
            RogueDHCPv6Detector(
                trusted_servers=ipv6.rogue_dhcpv6.trusted_servers,
                learn_trusted_server=ipv6.rogue_dhcpv6.learn_trusted_server,
                learning_seconds=ipv6.rogue_dhcpv6.learning_seconds,
                alert_on_multiple_servers=ipv6.rogue_dhcpv6.alert_on_multiple_servers,
                server_window_seconds=ipv6.rogue_dhcpv6.server_window_seconds,
                cooldown=ipv6.rogue_dhcpv6.cooldown,
                whitelist=config.whitelist,
            )
        )

    return detectors


def _parse_whitelist(entries: List[str]) -> List[IPNetwork]:
    """Turns whitelist strings (exact IPs or CIDR ranges, IPv4 and IPv6
    mixed) into networks we can do fast `in` checks against -- see
    src/addresses.py. A bare IP like "10.0.0.5" is a /32 (or /128), a zone
    ID is dropped, and an invalid entry is skipped with a warning."""
    return parse_networks(entries, "whitelist")


class DetectionEngine:
    """Runs every packet past the active detectors, one at a time."""

    def __init__(
        self,
        database: Database,
        detectors: List[Detector],
        whitelist: List[str] | None = None,
        notifier: NotificationDispatcher | None = None,
        pcap_exporter: PcapExporter | None = None,
        auto_blocker: AutoBlocker | None = None,
        threat_intel: ThreatIntelLookup | None = None,
        geoip: GeoIPLookup | None = None,
        report_scheduler: ReportScheduler | None = None,
        siem: SiemForwarder | None = None,
        plugin_host: Optional[PluginHost] = None,
        incidents: Optional[IncidentService] = None,
        assets: Optional[AssetService] = None,
    ) -> None:
        # detectors should already be built/configured by build_detectors() before
        # they get here, this class doesn't do any of that itself
        self.database = database
        self.detectors = detectors
        self._whitelist_networks = _parse_whitelist(whitelist or [])
        self.notifier = notifier
        self.pcap_exporter = pcap_exporter
        self.auto_blocker = auto_blocker
        self.threat_intel = threat_intel
        self.geoip = geoip
        self.report_scheduler = report_scheduler
        self.siem = siem
        # custom detector plugins (src/plugins/), run after the built-in
        # detectors; None when plugins are disabled
        self.plugin_host = plugin_host
        # incident correlation (src/incidents/); None when it is disabled
        self.incidents = incidents
        # the device inventory (src/assets/); None when it is disabled
        self.assets = assets
        self._packet_count = 0
        self._event_count = 0

    @property
    def packet_count(self) -> int:
        """how many packets we've seen so far"""
        return self._packet_count

    @property
    def event_count(self) -> int:
        """how many events have fired total"""
        return self._event_count

    def _is_whitelisted(self, src_ip: str | None) -> bool:
        """True if src_ip matches an exact IP or falls inside a CIDR range
        from the whitelist, comparing IPv4 with IPv4 and IPv6 with IPv6."""
        if src_ip is None:
            return False
        return in_networks(src_ip, self._whitelist_networks)

    def handle_packet(self, packet: PacketInfo) -> None:
        """This is the callback the sniffer calls per packet. Runs it through
        every detector and logs whatever comes back."""
        self._packet_count += 1
        if self.pcap_exporter is not None:
            try:
                self.pcap_exporter.add_packet(packet)
            except Exception:  # noqa: BLE001 - buffering failures must not affect capture
                logger.exception("PcapExporter raised an exception buffering a packet")
        if self.auto_blocker is not None:
            try:
                self.auto_blocker.maybe_check_expired()
            except Exception:  # noqa: BLE001 - expiry-check failures must not affect capture
                logger.exception("AutoBlocker raised an exception checking for expired blocks")
        if self.report_scheduler is not None:
            # same once-a-minute piggyback as the expiry check above
            try:
                self.report_scheduler.maybe_run()
            except Exception:  # noqa: BLE001 - report failures must not affect capture
                logger.warning("ReportScheduler raised an exception", exc_info=True)
        if self.incidents is not None:
            # closes idle incidents also while nothing raises events
            try:
                self.incidents.tick()
            except Exception:  # noqa: BLE001 - correlation failures must not affect capture
                logger.exception("IncidentService raised an exception")
        if self.plugin_host is not None:
            # on_tick piggybacks on packets like the checks above, whatever
            # their source; at most about once a second
            try:
                tick_events = self.plugin_host.maybe_tick(packet.timestamp)
            except Exception:  # noqa: BLE001 - plugins must not affect capture
                logger.exception("PluginHost raised an exception running on_tick")
                tick_events = []
            for event in tick_events:
                self._dispatch(event, None)
        if self.assets is not None:
            # before the whitelist: a whitelisted device is a device too
            try:
                asset_events = self.assets.observe(packet)
            except Exception:  # noqa: BLE001 - inventory failures must not affect capture
                logger.exception("AssetService raised an exception")
                asset_events = []
            for event in asset_events:
                # a new device's event may be raised on someone else's packet
                self._dispatch(event, packet if event.mac is not None and event.mac == packet.eth_src else None)
        if self._is_whitelisted(packet.src_ip):
            logger.debug("Skipping detection for whitelisted source IP %s", packet.src_ip)
            return
        for detector in self.detectors:
            try:
                events = detector.process_packet(packet)
            except Exception:  # noqa: BLE001 - don't let one broken detector take down the whole capture
                logger.exception("Detector '%s' raised an exception", detector.name)
                continue
            for event in events:
                self._dispatch(event, packet)
        if self.plugin_host is not None:
            try:
                plugin_events = self.plugin_host.process_packet(packet)
            except Exception:  # noqa: BLE001 - plugins must not affect capture
                logger.exception("PluginHost raised an exception")
                plugin_events = []
            for event in plugin_events:
                self._dispatch(event, packet)

    def _dispatch(self, event: Event, packet: Optional[PacketInfo]) -> None:
        """Stores one event and hands it to every consumer, each isolated
        from the others. packet is the one that triggered it (None for a
        plugin's on_tick event, which has no packet: no PCAP export)."""
        self.database.log_event(event)
        self._event_count += 1
        # runs before the alert log line + notifications so both
        # carry the enriched details
        if self.geoip is not None:
            try:
                self.geoip.enrich(event)
            except Exception:  # noqa: BLE001 - GeoIP failures must not affect capture
                logger.exception("GeoIPLookup raised an exception")
        intel = None
        if self.threat_intel is not None:
            try:
                intel = self.threat_intel.enrich(event)
            except Exception:  # noqa: BLE001 - threat intel failures must not affect capture
                logger.exception("ThreatIntelLookup raised an exception")
        logger.warning(
            "ALERT [%s] source=%s :: %s",
            event.event_type,
            event.source_ip,
            event.details,
        )
        if self.incidents is not None:
            # after the lookups above, so the cache already has this
            # source's threat intel
            try:
                self.incidents.handle(event)
            except Exception:  # noqa: BLE001 - correlation failures must not affect capture
                logger.exception("IncidentService raised an exception")
        if self.siem is not None:
            # only queues the event; delivery runs on the
            # forwarder's own threads, never in the capture path
            try:
                self.siem.forward(event, packet=packet, threat=intel)
            except Exception:  # noqa: BLE001 - SIEM failures must not affect capture
                logger.exception("SiemForwarder raised an exception")
        if self.notifier is not None:
            try:
                self.notifier.notify(event)
            except Exception:  # noqa: BLE001 - notification failures must not affect capture
                logger.exception("NotificationDispatcher raised an exception")
        if self.pcap_exporter is not None and packet is not None:
            try:
                self.pcap_exporter.export(event, packet)
            except Exception:  # noqa: BLE001 - pcap export failures must not affect capture
                logger.exception("PcapExporter raised an exception")
        if self.auto_blocker is not None:
            try:
                self.auto_blocker.maybe_block(event)
            except Exception:  # noqa: BLE001 - auto-block failures must not affect capture
                logger.exception("AutoBlocker raised an exception")
