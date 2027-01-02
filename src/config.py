"""Config loading for NetSentry.

Everything's a dataclass with defaults baked in, so config.yaml only needs to
list the values you actually want to change -- anything missing just falls
back to whatever's below. Kept it this way so people don't have to copy a
giant yaml file around just to tweak one threshold.
"""

from __future__ import annotations

import copy
import os
import re
from dataclasses import dataclass, field, fields, is_dataclass
from pathlib import Path
from typing import Any, Dict, List, Tuple

import yaml


@dataclass
class PortScanConfig:
    """Thresholds for port scan detection."""

    enabled: bool = True
    port_threshold: int = 15
    time_window: float = 10.0
    cooldown: float = 30.0


@dataclass
class ArpSpoofConfig:
    """Thresholds for ARP spoofing detection."""

    enabled: bool = True
    cooldown: float = 60.0


@dataclass
class DosConfig:
    """Thresholds for SYN flood / basic DoS detection."""

    enabled: bool = True
    syn_threshold: int = 100
    time_window: float = 5.0
    cooldown: float = 30.0


@dataclass
class TrafficAnomalyConfig:
    """Thresholds for general statistical traffic anomaly detection."""

    enabled: bool = True
    window_seconds: float = 10.0
    baseline_windows: int = 6
    multiplier: float = 3.0
    min_baseline_samples: int = 3


@dataclass
class DnsTunnelConfig:
    """Thresholds for DNS tunneling detection -- see src/detectors.py.

    Tunneling hides data (exfil or C2) inside DNS queries, which shows up as
    long, high-entropy subdomain labels, abnormally high query rates from one
    host, and heavy use of record types like TXT/NULL/CNAME.
    """

    enabled: bool = True
    # flag a query whose longest subdomain label exceeds this many characters
    max_subdomain_length: int = 50
    # flag a source IP issuing more DNS queries than this in a rolling 60s window
    max_queries_per_minute: int = 60
    # flag a subdomain whose Shannon entropy (bits/char) exceeds this
    entropy_threshold: float = 3.5
    # record types commonly abused for tunneling, weighted more heavily
    suspicious_query_types: List[str] = field(
        default_factory=lambda: ["TXT", "NULL", "CNAME"]
    )
    # seconds to wait before re-alerting on the same source IP
    cooldown: float = 60.0


@dataclass
class TlsAnomalyConfig:
    """Thresholds for TLS/HTTPS anomaly detection -- see src/detectors.py.

    Flags TLS handshakes on two independent fronts: a client's JA3
    fingerprint matching a known-malicious blocklist, and a server
    certificate showing signs of hastily-stood-up C2 infrastructure
    (self-signed, expired, short-lived, or very recently issued).
    """

    enabled: bool = True
    # path to a local file of known-malicious JA3 hashes, one per line
    ja3_blocklist_path: str = "data/ja3_blocklist.txt"
    # flag certificates whose issuer and subject are identical
    flag_self_signed: bool = True
    # flag certificates that are expired or not yet valid
    flag_expired_certs: bool = True
    # flag certificates valid for fewer than this many days
    flag_short_validity_days: int = 7
    # flag certificates issued more recently than this many days ago
    flag_recently_issued_days: int = 2
    # seconds to wait before re-alerting on the same source IP
    cooldown: float = 60.0


@dataclass
class MlAnomalyConfig:
    """Thresholds for ML-based anomaly detection -- see src/detectors.py
    (MLAnomalyDetector) and src/ml_features.py. Disabled by default: this
    detector needs a trained model (scripts/train_ml_model.py) before it can
    do anything, and a fresh install has no model to load yet.
    """

    enabled: bool = False
    # where MLAnomalyDetector loads its trained model from, and where
    # scripts/train_ml_model.py saves one to by default
    model_path: str = "data/ml_model.joblib"
    # "isolation_forest" or "random_forest" -- also read by
    # scripts/train_ml_model.py as its default training algorithm
    algorithm: str = "isolation_forest"
    # expected proportion of anomalous traffic in the training set; passed
    # to IsolationForest's own `contamination` parameter at training time,
    # not used at inference time
    contamination: float = 0.05
    # a window scoring below this is flagged as anomalous -- see
    # MLAnomalyDetector._score for what "score" means for each algorithm
    anomaly_score_threshold: float = -0.5
    # size (seconds) of the rolling per-source-IP window used to compute
    # traffic features -- see src/ml_features.py
    feature_window_seconds: int = 10
    # seconds to wait before re-alerting on the same source IP
    cooldown: float = 60.0


@dataclass
class BruteForceConfig:
    """Thresholds for brute-force login attempt detection -- see
    src/detectors.py (BruteForceDetector).

    Only counts new TCP connection attempts (SYN without ACK) to the
    login-related ports below, never every packet of an established
    session, so one long legitimate SSH/RDP session can't look like an
    attack.
    """

    enabled: bool = True
    # service name -> destination port(s) whose connection attempts count as
    # login attempts. Setting this in config.yaml replaces the whole mapping.
    monitored_ports: Dict[str, List[int]] = field(
        default_factory=lambda: {
            "SSH": [22],
            "RDP": [3389],
            "FTP": [21],
            "Telnet": [23],
            "SMB": [445],
            "MySQL": [3306],
            "PostgreSQL": [5432],
            "VNC": [5900],
        }
    )
    # web logins live on the same ports as all other web traffic (every page
    # load opens fresh connections), so they're off unless switched on here
    monitor_http: bool = False
    http_ports: Dict[str, List[int]] = field(
        default_factory=lambda: {"HTTP": [80, 8080], "HTTPS": [443]}
    )
    # new connection attempts from one source IP to one destination
    # host:port within window_seconds that trigger a single-target alert
    max_attempts: int = 10
    window_seconds: int = 60
    # service name -> max_attempts override for that service, e.g. {"RDP": 5}
    per_service_thresholds: Dict[str, int] = field(default_factory=dict)
    # attempts from one source IP across *all* monitored hosts/services
    # within window_seconds that trigger a multi-target (spraying) alert
    multi_target_threshold: int = 20
    # seconds to wait before re-alerting on the same source IP
    cooldown: float = 60.0


@dataclass
class IcmpConfig:
    """Thresholds for ICMP flood / ping sweep / oversized ping detection --
    see src/detectors.py (ICMPDetector).

    Only ICMP echo requests (type 8) count, never echo replies or error
    messages, so a busy host answering pings can't look like an attacker.
    """

    enabled: bool = True
    # echo requests from one source IP within flood_window_seconds that
    # trigger a flood alert
    flood_max_packets: int = 100
    flood_window_seconds: int = 10
    # distinct destination IPs one source IP pings within
    # sweep_window_seconds that trigger a sweep alert
    sweep_max_hosts: int = 15
    sweep_window_seconds: int = 30
    # flag echo requests bigger than large_packet_bytes (captured frame size)
    # -- ping-of-death style packets or ICMP tunneling
    flag_large_packets: bool = True
    large_packet_bytes: int = 1000
    # seconds to wait before re-alerting on the same source IP, tracked
    # separately for each of the three event types
    cooldown: float = 60.0


@dataclass
class DhcpConfig:
    """Thresholds for DHCP starvation / rogue DHCP server detection -- see
    src/detectors.py (DHCPDetector)."""

    enabled: bool = True
    # distinct client MACs (DHCP chaddr) in DISCOVER/REQUEST messages from
    # one Ethernet source MAC within starvation_window_seconds that trigger
    # a starvation alert
    starvation_max_clients: int = 20
    starvation_window_seconds: int = 30
    # legitimate DHCP server IPs; any other server answering is a rogue
    trusted_servers: List[str] = field(default_factory=list)
    # with no trusted_servers, trust the first server seen in the first
    # learning_seconds of capture -- never used when trusted_servers is set
    learn_trusted_server: bool = True
    learning_seconds: int = 120
    # with nothing trusted (or learned), alert once more than one distinct
    # server answers within server_window_seconds
    alert_on_multiple_servers: bool = True
    server_window_seconds: int = 300
    # seconds to wait before re-alerting on the same source MAC / server,
    # tracked separately per event type
    cooldown: float = 60.0


@dataclass
class BeaconingConfig:
    """Thresholds for beaconing (C2 callback) detection -- see
    src/detectors.py (BeaconingDetector).

    Only counts new connections (TCP SYN without ACK, or the first UDP
    packet of a flow after a gap), never every packet of an established
    session, and collapses bursts of parallel connections into one.
    """

    enabled: bool = True
    # connection events to one (source IP, destination IP, destination
    # port) triple needed before that triple is evaluated at all
    min_connections: int = 12
    # how far back connection timestamps are kept
    observation_window_seconds: int = 3600
    # max coefficient of variation (stdev / mean) of the intervals between
    # connections for them to count as regular -- 0.15 = 15% jitter
    max_jitter_ratio: float = 0.15
    # only intervals within this range count, so rapid bursts and very slow
    # patterns are ignored
    min_interval_seconds: int = 5
    max_interval_seconds: int = 900
    # ports that are periodic by nature (DNS, NTP, DHCP, mDNS, SSDP), on
    # either end of the connection
    ignore_ports: List[int] = field(default_factory=lambda: [53, 123, 67, 68, 5353, 1900])
    # known periodic destinations (IPs or CIDR ranges), e.g. update servers
    # or monitoring systems
    ignore_destinations: List[str] = field(default_factory=list)
    # also check traffic where both ends are private/internal
    include_internal: bool = False
    # seconds between re-evaluations of one triple, so the statistics aren't
    # recomputed on every packet
    evaluate_every_seconds: int = 30
    # seconds to wait before re-alerting on the same triple
    cooldown: float = 3600.0


@dataclass
class ExfiltrationConfig:
    """Thresholds for data exfiltration detection -- see src/detectors.py
    (ExfiltrationDetector).

    Only internal-to-external traffic counts as outbound (external-to-
    internal as inbound, for the out/in ratio); internal-to-internal
    traffic is ignored. Megabytes here are 1024 * 1024 bytes.
    """

    enabled: bool = True
    # sliding window outbound volume is measured over
    window_seconds: int = 300
    # outbound MB from one internal host to external destinations within
    # window_seconds that trigger an alert
    max_outbound_mb: float = 100.0
    # outbound MB from one internal host to a single external IP within
    # window_seconds that trigger an alert
    max_single_destination_mb: float = 50.0
    # outbound/inbound byte ratio above which volume counts as upload-heavy
    # (guards against flagging normal downloads and streaming)...
    min_out_in_ratio: float = 10.0
    # ...once outbound reaches this many bytes (10 MB) -- also the minimum
    # for the baseline check, to avoid noise on tiny transfers
    min_bytes_for_ratio: int = 10485760
    # also alert when a host's outbound volume is far above its own learned
    # normal level: baseline_multiplier times its moving average, once
    # baseline_min_samples windows have been learned
    baseline_enabled: bool = True
    baseline_multiplier: float = 5.0
    baseline_min_samples: int = 24
    # known heavy-upload destinations (IPs or CIDR ranges), e.g. backup
    # services or cloud storage
    ignore_destinations: List[str] = field(default_factory=list)
    # ports to skip, on either end of the connection
    ignore_ports: List[int] = field(default_factory=list)
    # seconds to wait before re-alerting on the same source IP, tracked
    # separately for each of the four conditions
    cooldown: float = 300.0


@dataclass
class NdpSpoofingConfig:
    """Thresholds for IPv6 Neighbor Discovery spoofing detection -- see
    src/detectors.py (NDPSpoofingDetector), the IPv6 counterpart of ARP
    spoofing detection."""

    enabled: bool = True
    # times the MAC claiming one IPv6 address may change within
    # window_seconds before it alerts (an unsolicited Neighbor Advertisement
    # overriding a known binding alerts on its own, whatever this says)
    max_mac_changes: int = 1
    window_seconds: int = 300
    # distinct IPv6 addresses one MAC may claim within window_seconds -- a
    # host's link-local, stable and temporary (privacy) addresses stay far
    # below this
    max_addresses_per_mac: int = 20
    # seconds to wait before re-alerting on the same address / MAC, tracked
    # separately per pattern
    cooldown: float = 60.0


@dataclass
class RogueRaConfig:
    """Thresholds for rogue IPv6 Router Advertisement detection -- see
    src/detectors.py (RogueRADetector)."""

    enabled: bool = True
    # legitimate routers: link-local addresses (fe80::1) or MAC addresses
    trusted_routers: List[str] = field(default_factory=list)
    # with no trusted_routers, trust the first router seen in the first
    # learning_seconds of capture -- never used when trusted_routers is set
    learn_trusted_router: bool = True
    learning_seconds: int = 120
    # Router Advertisements (from any source) within ra_flood_window_seconds
    # that count as an RA flood
    ra_flood_max: int = 30
    ra_flood_window_seconds: int = 10
    # seconds to wait before re-alerting on the same router, tracked
    # separately per event type
    cooldown: float = 60.0


@dataclass
class RogueDhcpv6Config:
    """Thresholds for rogue DHCPv6 server detection -- see src/detectors.py
    (RogueDHCPv6Detector), the DHCPv6 counterpart of the dhcp section."""

    enabled: bool = True
    # legitimate DHCPv6 servers: their addresses (usually link-local) or
    # server identifiers (DUIDs as hex, colons optional)
    trusted_servers: List[str] = field(default_factory=list)
    # with no trusted_servers, trust the first server seen in the first
    # learning_seconds of capture -- never used when trusted_servers is set
    learn_trusted_server: bool = True
    learning_seconds: int = 120
    # with nothing trusted (or learned), alert once more than one distinct
    # server answers within server_window_seconds
    alert_on_multiple_servers: bool = True
    server_window_seconds: int = 300
    # seconds to wait before re-alerting on the same server
    cooldown: float = 60.0


@dataclass
class Ipv6Config:
    """IPv6 support -- see README.md "IPv6 Support". With enabled off,
    NetSentry captures and analyses IPv4 and ARP only, as before 3.4.0."""

    enabled: bool = True
    # IPv6 sources are counted per prefix of this length by the volume and
    # scan detectors (port scan, SYN flood, brute force, ICMP, DNS tunnel
    # query rate), since one attacker usually controls a whole /64; 128
    # counts every address on its own
    aggregate_prefix_length: int = 64
    # automatic blocking of an IPv6 source blocks its aggregation prefix
    # instead of the single address (only for prefixes of /48 or longer)
    block_prefix: bool = False
    ndp_spoofing: NdpSpoofingConfig = field(default_factory=NdpSpoofingConfig)
    rogue_ra: RogueRaConfig = field(default_factory=RogueRaConfig)
    rogue_dhcpv6: RogueDhcpv6Config = field(default_factory=RogueDhcpv6Config)


@dataclass
class DatabaseConfig:
    """SQLite event database settings."""

    path: str = "netsentry.db"


@dataclass
class LoggingConfig:
    """Application logging settings."""

    level: str = "INFO"
    file: str = "netsentry.log"


@dataclass
class DiscordConfig:
    """Discord webhook settings for critical event alerts."""

    enabled: bool = False
    webhook_url: str = ""


@dataclass
class TelegramConfig:
    """Telegram Bot API settings for critical event alerts."""

    enabled: bool = False
    bot_token: str = ""
    chat_id: str = ""


@dataclass
class EmailConfig:
    """SMTP settings for critical event alerts."""

    enabled: bool = False
    smtp_host: str = ""
    smtp_port: int = 587
    username: str = ""
    password: str = ""
    from_addr: str = ""
    to_addr: str = ""
    use_tls: bool = True


@dataclass
class SlackConfig:
    """Slack incoming webhook settings for critical event alerts -- see
    src/webhooks/slack.py. The webhook URL is a secret: the
    NETSENTRY_SLACK_WEBHOOK_URL environment variable wins over
    webhook_url."""

    enabled: bool = False
    webhook_url: str = ""
    # only critical events at or above this level are sent -- see
    # EVENT_SEVERITY / SEVERITY_LEVELS in src/notifications.py. "low" sends
    # every critical event, like the other channels
    min_severity: str = "low"
    include_details: bool = True
    # "here", "channel" or a user group ID, added to critical-severity
    # events only. The operator's choice, never taken from event data
    mention: str = ""
    # ignored by webhooks that don't allow overriding them
    username: str = "NetSentry"
    icon_emoji: str = ":shield:"
    # adds an "Open dashboard" button when set
    dashboard_url: str = ""
    # allow a webhook host other than hooks.slack.com / hooks.slack-gov.com
    allow_custom_host: bool = False


@dataclass
class TeamsConfig:
    """Microsoft Teams (Workflows webhook) settings for critical event
    alerts -- see src/webhooks/teams.py. The NETSENTRY_TEAMS_WEBHOOK_URL
    environment variable wins over webhook_url."""

    enabled: bool = False
    webhook_url: str = ""
    min_severity: str = "low"
    include_details: bool = True
    # a display name shown as text on critical-severity events; never a
    # real @mention, and never taken from event data
    mention: str = ""
    # adds an "Open dashboard" action when set
    dashboard_url: str = ""
    # allow a webhook host other than the Microsoft Workflows ones
    allow_custom_host: bool = False


@dataclass
class NotificationsConfig:
    """Multi-channel alerting for critical events. Each channel defaults to
    disabled -- opting in means setting enabled: true plus that channel's
    fields in config.yaml."""

    # seconds to wait before re-alerting the same source IP + event type on
    # a given channel, so a sustained attack doesn't spam every packet
    cooldown: float = 300.0
    discord: DiscordConfig = field(default_factory=DiscordConfig)
    telegram: TelegramConfig = field(default_factory=TelegramConfig)
    email: EmailConfig = field(default_factory=EmailConfig)
    slack: SlackConfig = field(default_factory=SlackConfig)
    teams: TeamsConfig = field(default_factory=TeamsConfig)


@dataclass
class PcapExportConfig:
    """Settings for automatically exporting suspicious traffic to .pcap
    files -- see src/pcap_export.py. Disabled by default; opting in means
    setting enabled: true in config.yaml."""

    enabled: bool = False
    output_dir: str = "captures/"
    # rotate to a new file once a single export would exceed this size
    max_file_size_mb: int = 50
    # how many seconds of buffered context to keep around/export alongside
    # the packet that actually triggered a critical event
    capture_window_seconds: int = 10


@dataclass
class AutoBlockConfig:
    """Automatic firewall blocking of source IPs behind critical events --
    see src/auto_block.py. Disabled by default, and dry_run defaults to
    true even once enabled, so opting in never silently blocks real traffic
    -- see README.md "Automatic Blocking" for the full safety rundown."""

    enabled: bool = False
    # minutes a block stays in place before AutoBlocker lifts it again; 0 = permanent
    block_duration_minutes: int = 60
    # only events at or above this level get blocked -- see EVENT_SEVERITY /
    # SEVERITY_LEVELS in src/notifications.py for the ranking
    min_severity: str = "high"
    # log what WOULD be blocked instead of actually touching the firewall
    dry_run: bool = True


@dataclass
class AbuseIPDBConfig:
    """AbuseIPDB API settings for threat intel lookups."""

    enabled: bool = False
    api_key: str = ""
    # how far back (days) AbuseIPDB should look for reports on an IP
    max_age_days: int = 90


@dataclass
class VirusTotalConfig:
    """VirusTotal API settings for threat intel lookups."""

    enabled: bool = False
    api_key: str = ""


@dataclass
class ThreatIntelConfig:
    """AbuseIPDB/VirusTotal reputation lookups for the source IPs behind
    critical events -- see src/threat_intel.py. Disabled by default since
    both services need an API key the user has to supply; either one can be
    used on its own."""

    enabled: bool = False
    abuseipdb: AbuseIPDBConfig = field(default_factory=AbuseIPDBConfig)
    virustotal: VirusTotalConfig = field(default_factory=VirusTotalConfig)
    # only events at or above this level get looked up, to conserve API
    # quota -- see EVENT_SEVERITY / SEVERITY_LEVELS in src/notifications.py
    min_severity: str = "high"
    # hours a lookup result for an IP is reused before querying again
    cache_ttl_hours: int = 24


@dataclass
class GeoIPConfig:
    """Offline GeoIP lookups (country/city, optionally network owner) for
    the IPs behind events -- see src/geoip.py. Disabled by default since
    it needs a MaxMind-format database file the user downloads themselves
    (MaxMind GeoLite2 or DB-IP Lite)."""

    enabled: bool = False
    # city or country database (GeoLite2-City/-Country, DB-IP City/Country Lite)
    database_path: str = "data/GeoLite2-City.mmdb"
    # optional ASN database (GeoLite2-ASN, DB-IP ASN Lite) for the network
    # owner, e.g. "AS15169 Google LLC" -- empty means don't look it up
    asn_database_path: str = ""


@dataclass
class ReportsConfig:
    """PDF summary reports -- see src/reports/. On-demand reports (CLI
    --report, the dashboard's download button) always work; `enabled` only
    turns on the scheduled daily/weekly ones, which are opt-in."""

    enabled: bool = False
    # where scheduled (and, by default, on-demand CLI) reports are written
    output_dir: str = "reports/"
    # report on the previous day, generated daily at daily_time (local
    # time, "HH:MM")
    daily: bool = True
    daily_time: str = "08:00"
    # report on the previous 7 days, generated every weekly_day (e.g.
    # "monday") at weekly_time (local time, "HH:MM")
    weekly: bool = True
    weekly_day: str = "monday"
    weekly_time: str = "08:00"
    # rows in the notable events table (critical events first, newest first)
    max_notable_events: int = 20
    # rows in the top source IPs table
    top_n_sources: int = 10
    # scheduled reports kept in output_dir -- the oldest beyond this are
    # deleted; 0 keeps them all
    keep_reports: int = 30


@dataclass
class SiemDestinationConfig:
    """One SIEM / syslog destination -- an entry of siem.destinations,
    checked by parse_siem_destinations() below. host/port are for the
    network transports, ca_file..verify for tls only, path..backup_count
    for file only."""

    name: str
    # "rfc5424", "cef" or "json"
    format: str
    # "udp", "tcp", "tls" or "file"
    transport: str
    host: str = ""
    # 0 means the transport's usual port: 514 for udp/tcp, 6514 for tls
    port: int = 0
    # only events at or above this level are sent -- see EVENT_SEVERITY /
    # SEVERITY_LEVELS in src/notifications.py
    min_severity: str = "low"
    # tls: a CA bundle to verify the collector against instead of the
    # system's, and a client certificate + key for mutual TLS
    ca_file: str = ""
    client_cert: str = ""
    client_key: str = ""
    # tls: verify the collector's certificate and hostname -- only ever
    # turn this off for testing
    verify: bool = True
    # file: where the events are written, rotated at max_size_mb with
    # backup_count old files kept
    path: str = ""
    max_size_mb: float = 50
    backup_count: int = 5
    # tcp/tls: "auto" (octet counting for rfc5424/cef, one per line for
    # json), "octet_counting" or "newline"
    framing: str = "auto"


@dataclass
class SiemConfig:
    """Forwarding every detected event to SIEMs and syslog collectors --
    see src/siem/ and README.md "SIEM and Syslog Forwarding". Disabled by
    default. destinations stays the list of mappings from config.yaml;
    parse_siem_destinations() turns it into SiemDestinationConfig objects
    at startup, skipping (and reporting) any invalid one."""

    enabled: bool = False
    destinations: List[Dict[str, Any]] = field(default_factory=list)
    # syslog HOSTNAME and the sensor name in every format; empty means this
    # machine's hostname
    hostname: str = ""
    # syslog APP-NAME
    app_name: str = "netsentry"
    # syslog facility name: kern, user, ..., local0-local7
    facility: str = "local0"
    # events held in memory per destination while it can't keep up; the
    # oldest are dropped beyond this
    queue_size: int = 10000
    # include the human-readable details text in what's sent
    include_details: bool = True
    # JSON format only: Elastic Common Schema field names
    ecs_fields: bool = False


@dataclass
class AuthConfig:
    """Dashboard user accounts, login sessions and roles -- see src/auth.py
    and README.md "Dashboard Authentication". Disabled by default so
    existing installs keep working unchanged; once enabled, the session
    login replaces web.username/web.password Basic Auth."""

    enabled: bool = False
    # absolute session length, however active the user is
    session_lifetime_minutes: int = 480
    # sign out after this long without any request
    idle_timeout_minutes: int = 60
    # failed logins for one username or one client IP before a lockout...
    max_failed_logins: int = 5
    # ...lasting this long (it always expires on its own)
    lockout_minutes: int = 15
    min_password_length: int = 12
    # random key that signs session cookies, created on first start and
    # reused after that so sessions survive a restart
    secret_key_path: str = "data/secret_key"
    # "auto" (Secure cookies whenever web.https is on), "true" or "false"
    cookie_secure: str = "auto"


@dataclass
class BlockManagementConfig:
    """Manual blocking from the dashboard and the CLI -- see
    src/block_management.py and README.md "Managing Blocked IPs". Shares
    the firewall commands and auto_block.dry_run with automatic blocking;
    the never-block safety rules aren't configurable."""

    enabled: bool = True
    # duration of a manual block when none is given; 0 = permanent
    default_duration_minutes: int = 60
    # longest non-permanent manual block (7 days)
    max_duration_minutes: int = 10080
    # whether manual blocks may be permanent (never expire)
    allow_permanent: bool = True
    # active manual blocks at most, so the firewall rule table can't be flooded
    max_manual_blocks: int = 500
    # audit log and block history entries older than this are pruned at startup
    audit_keep_days: int = 365


@dataclass
class WebConfig:
    """Flask dashboard settings."""

    host: str = "127.0.0.1"
    port: int = 5000
    refresh_interval: int = 5
    # basic auth creds -- leave blank to disable auth entirely (default, since
    # this is meant to run on localhost anyway)
    username: str = ""
    password: str = ""
    # serves over https w/ a self-signed cert, generated automatically the
    # first time if it's not already sitting at cert_file/key_file
    https: bool = False
    cert_file: str = "certs/netsentry-cert.pem"
    key_file: str = "certs/netsentry-key.pem"


@dataclass
class LiveStreamConfig:
    """The dashboard's live event stream (/api/stream, Server-Sent Events)
    -- see src/live_stream/ and README.md "Live Event Stream". Values that
    would be unsafe are clamped by check_live_stream_config() below."""

    enabled: bool = True
    # how often the shared poller reads new events from the database
    # (minimum 250); the stream's latency is about this long
    poll_interval_ms: int = 1000
    # comment lines sent on an idle stream so proxies keep it open
    heartbeat_seconds: int = 15
    # open streams at most: in total, per signed-in user, per client address
    max_clients: int = 50
    max_clients_per_user: int = 5
    max_clients_per_ip: int = 10
    # events waiting for one slow client before the oldest are dropped
    client_queue_size: int = 500
    # events sent to one client per second; the rest of a burst is
    # summarized ("+N more"), the database still has every event
    max_events_per_second: int = 20
    # events read from the database per poll
    batch_size: int = 100
    # recent events a newly connected client receives first
    replay_on_connect: int = 25
    # how often an open stream re-checks its login session
    session_recheck_seconds: int = 30


@dataclass
class PluginEntryConfig:
    """One plugin to load -- an entry of plugins.load, checked by
    parse_plugin_entries() below. config is handed to the plugin (deep
    copied) as its own settings; nothing else from this file ever is."""

    # the plugin's file (<name>.py) or package (<name>/) in plugins.directory
    name: str
    # SHA-256 of the plugin's code, as --plugins-hash prints it; empty
    # means unpinned (refused when plugins.require_hash is on)
    sha256: str = ""
    config: Dict[str, Any] = field(default_factory=dict)
    # opt-ins, both off by default: critical events get notifications,
    # PCAP export, threat intel and the SIEM severity handling of the
    # built-in critical events; auto-block lets events reach auto_block
    treat_as_critical: bool = False
    allow_auto_block: bool = False
    # circuit breaker: disabled for the run when slower than this on
    # average (over 1000+ calls), or after more than max_errors exceptions
    # within error_window_seconds
    max_avg_ms_per_packet: float = 1.0
    max_errors: int = 10
    error_window_seconds: int = 300


@dataclass
class PluginsConfig:
    """Custom detector plugins -- see src/plugins/, docs/plugins.md and
    docs/plugin-design.md. Disabled by default: nothing is ever imported
    unless enabled is on and the plugin is named in load. Plugins are
    trusted code running with NetSentry's own privileges, not sandboxed.
    load stays the list of mappings from config.yaml; parse_plugin_entries()
    turns it into PluginEntryConfig objects at startup, skipping (and
    reporting) any invalid one."""

    enabled: bool = False
    # the only place plugins are loaded from; it must be writable only by
    # the administrator (checked on POSIX at startup)
    directory: str = "plugins/"
    # refuse every plugin in load that has no sha256 pin
    require_hash: bool = False
    # events one plugin may raise per second; the excess is dropped
    max_events_per_second: int = 50
    # one event per plugin, event type and source within this many seconds
    default_cooldown_seconds: int = 60
    load: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class IncidentNotificationsConfig:
    """Notifications about incidents (incidents.notifications) -- off by
    default. Sent through the existing notification channels."""

    enabled: bool = False
    # incidents at this severity or above are announced
    min_severity: str = "high"
    # announce again when an open incident's severity goes up
    notify_on_escalation: bool = True
    # one notification per incident within this many seconds
    cooldown_seconds: int = 600


@dataclass
class IncidentsConfig:
    """Incident correlation -- see src/incidents/, docs/incidents.md and
    docs/incidents-design.md. Unsafe values are clamped by
    validate_incidents() below."""

    enabled: bool = True
    # an event joins its actor's incident when within this many seconds
    # of the incident's last event
    window_seconds: int = 900
    # an incident with no new event for this long is closed
    idle_close_seconds: int = 1800
    # open incidents at most; past that, new actors share an overflow
    # incident per stage
    max_open_incidents: int = 5000
    # events linked to one incident at most (its counts keep going up)
    max_events_per_incident: int = 5000
    # link an incident to the earlier one whose victim it came from
    link_by_host: bool = True
    pivot_window_seconds: int = 3600
    # closed incidents are deleted after this many days; 0 keeps them
    keep_days: int = 365
    # event type -> stage, overriding the built-in table
    stage_overrides: Dict[str, str] = field(default_factory=dict)
    notifications: IncidentNotificationsConfig = field(default_factory=IncidentNotificationsConfig)
    # send a summary event per incident change to the SIEM forwarder
    siem_summary: bool = False


@dataclass
class MacFloodConfig:
    """MAC flood detection (assets.mac_flood). The same two limits also
    decide how fast new devices are admitted to the inventory, whether or
    not the event is enabled."""

    enabled: bool = True
    # new MAC addresses on one segment within window_seconds that are still
    # normal; more raise an event and are not stored
    max_new_macs: int = 30
    window_seconds: int = 60


@dataclass
class AssetsConfig:
    """The passive device inventory -- see src/assets/, docs/assets.md and
    docs/assets-design.md. It never sends a packet. Unsafe values are
    clamped by validate_assets() below."""

    enabled: bool = True
    # devices first seen this long after a segment's first observation are
    # approved without an event; 0 = no learning
    learning_hours: int = 24
    alert_on_new_device: bool = True
    # low, medium, high or critical
    new_device_severity: str = "medium"
    # phones change their randomized MAC often, so these are off by default
    alert_on_randomized_mac: bool = False
    # CIDR ranges on the monitored segment; empty = the interface's own
    local_networks: List[str] = field(default_factory=list)
    max_assets: int = 5000
    max_ips_per_asset: int = 32
    max_services_per_asset: int = 256
    # changes are written to the database this often, in one transaction
    flush_interval_seconds: int = 10
    online_threshold_minutes: int = 15
    stale_after_days: int = 90
    mac_flood: MacFloodConfig = field(default_factory=MacFloodConfig)
    # IEEE registry CSV files (--update-oui downloads them)
    oui_paths: List[str] = field(default_factory=lambda: ["data/oui.csv"])
    os_hints: bool = True
    # device names often contain a person's name: opt-in, twice
    collect_hostnames: bool = False
    include_hostname_in_alerts: bool = False


@dataclass
class Config:
    """Top-level NetSentry configuration."""

    # network interface(s) to capture on. config.yaml may specify a single
    # name (str) or a list of names -- a string is normalized into a
    # one-item list by _normalize_interfaces() below, so everything past
    # load_config() only ever deals with a list. Empty means "let Scapy pick
    # the OS default". The CLI's -i/--interface flag (main.py) takes
    # precedence over this when given.
    interfaces: List[str] = field(default_factory=list)
    port_scan: PortScanConfig = field(default_factory=PortScanConfig)
    arp_spoof: ArpSpoofConfig = field(default_factory=ArpSpoofConfig)
    dos: DosConfig = field(default_factory=DosConfig)
    traffic_anomaly: TrafficAnomalyConfig = field(default_factory=TrafficAnomalyConfig)
    dns_tunnel: DnsTunnelConfig = field(default_factory=DnsTunnelConfig)
    tls_anomaly: TlsAnomalyConfig = field(default_factory=TlsAnomalyConfig)
    ml_anomaly: MlAnomalyConfig = field(default_factory=MlAnomalyConfig)
    brute_force: BruteForceConfig = field(default_factory=BruteForceConfig)
    icmp: IcmpConfig = field(default_factory=IcmpConfig)
    dhcp: DhcpConfig = field(default_factory=DhcpConfig)
    beaconing: BeaconingConfig = field(default_factory=BeaconingConfig)
    exfiltration: ExfiltrationConfig = field(default_factory=ExfiltrationConfig)
    ipv6: Ipv6Config = field(default_factory=Ipv6Config)
    # source IPs/CIDR ranges that skip detection entirely, see src/engine.py
    whitelist: List[str] = field(default_factory=list)
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    web: WebConfig = field(default_factory=WebConfig)
    auth: AuthConfig = field(default_factory=AuthConfig)
    live_stream: LiveStreamConfig = field(default_factory=LiveStreamConfig)
    block_management: BlockManagementConfig = field(default_factory=BlockManagementConfig)
    notifications: NotificationsConfig = field(default_factory=NotificationsConfig)
    pcap_export: PcapExportConfig = field(default_factory=PcapExportConfig)
    auto_block: AutoBlockConfig = field(default_factory=AutoBlockConfig)
    threat_intel: ThreatIntelConfig = field(default_factory=ThreatIntelConfig)
    geoip: GeoIPConfig = field(default_factory=GeoIPConfig)
    reports: ReportsConfig = field(default_factory=ReportsConfig)
    siem: SiemConfig = field(default_factory=SiemConfig)
    plugins: PluginsConfig = field(default_factory=PluginsConfig)
    incidents: IncidentsConfig = field(default_factory=IncidentsConfig)
    assets: AssetsConfig = field(default_factory=AssetsConfig)


def _merge_dataclass(instance: Any, overrides: Dict[str, Any]) -> Any:
    """Recursively shoves override values from a dict onto a dataclass.

    Keys that don't match a known field are just skipped, not raised -- if
    someone typos a key in their yaml we don't want that to crash the whole
    app on startup, better to silently ignore it (yeah I know, not great for
    debugging, but this is a small tool not a bank).
    """
    for f in fields(instance):
        if f.name not in overrides:
            continue
        value = overrides[f.name]
        current = getattr(instance, f.name)
        if is_dataclass(current) and isinstance(value, dict):
            _merge_dataclass(current, value)
        else:
            setattr(instance, f.name, value)
    return instance


def _normalize_interfaces(config: Config) -> None:
    """The one place a single `interfaces: eth0` string gets turned into a
    one-item list -- every other consumer (sniffer.py, main.py) only ever
    has to deal with `config.interfaces` as a list."""
    if isinstance(config.interfaces, str):
        config.interfaces = [config.interfaces]


# env vars that override a single config value after config.yaml is merged
# in. Mostly for the Docker image, where config.yaml is mounted read-only
# but the container still needs the dashboard on 0.0.0.0 and the db/log
# inside the bind-mounted data/ and logs/ folders (see Dockerfile). The
# webhook URLs are secrets, so they can live in the environment (or an env
# file) instead of config.yaml.
_ENV_OVERRIDES = {
    "NETSENTRY_WEB_HOST": ("web", "host"),
    "NETSENTRY_DATABASE_PATH": ("database", "path"),
    "NETSENTRY_LOG_FILE": ("logging", "file"),
    "NETSENTRY_SLACK_WEBHOOK_URL": ("notifications", "slack", "webhook_url"),
    "NETSENTRY_TEAMS_WEBHOOK_URL": ("notifications", "teams", "webhook_url"),
}


def _apply_env_overrides(config: Config) -> None:
    """Applies any _ENV_OVERRIDES that are set (and not empty)."""
    for env_var, path in _ENV_OVERRIDES.items():
        value = os.environ.get(env_var)
        if value:
            target: Any = config
            for section in path[:-1]:
                target = getattr(target, section)
            setattr(target, path[-1], value.strip())


SIEM_FORMATS = ("rfc5424", "cef", "json")
SIEM_TRANSPORTS = ("udp", "tcp", "tls", "file")
SIEM_FRAMINGS = ("auto", "octet_counting", "newline")
# the port a network transport uses when a destination leaves it out
SIEM_DEFAULT_PORTS = {"udp": 514, "tcp": 514, "tls": 6514}
_SIEM_KEYS = {f.name for f in fields(SiemDestinationConfig)}


def _parse_siem_destination(entry: Any, severity_levels: List[str]) -> SiemDestinationConfig:
    """One siem.destinations entry as a SiemDestinationConfig. Raises
    ValueError with a readable reason if anything about it is wrong."""
    if not isinstance(entry, dict):
        raise ValueError("must be a mapping of settings")
    unknown = sorted(str(key) for key in entry if key not in _SIEM_KEYS)
    if unknown:
        raise ValueError(f"unknown setting(s) {unknown}")
    missing = [key for key in ("name", "format", "transport") if not entry.get(key)]
    if missing:
        raise ValueError(f"missing required setting(s) {missing}")

    destination = SiemDestinationConfig(**entry)
    for key in ("name", "format", "transport", "host", "min_severity", "ca_file",
                "client_cert", "client_key", "path", "framing"):
        if not isinstance(getattr(destination, key), str):
            raise ValueError(f"{key} must be a string")
    destination.format = destination.format.lower()
    destination.transport = destination.transport.lower()
    destination.min_severity = destination.min_severity.lower()
    destination.framing = destination.framing.lower()

    if destination.format not in SIEM_FORMATS:
        raise ValueError(f"format must be one of {list(SIEM_FORMATS)}, not {destination.format!r}")
    if destination.transport not in SIEM_TRANSPORTS:
        raise ValueError(
            f"transport must be one of {list(SIEM_TRANSPORTS)}, not {destination.transport!r}"
        )
    if destination.min_severity not in severity_levels:
        raise ValueError(
            f"min_severity must be one of {severity_levels}, not {destination.min_severity!r}"
        )
    if destination.framing not in SIEM_FRAMINGS:
        raise ValueError(f"framing must be one of {list(SIEM_FRAMINGS)}, not {destination.framing!r}")
    if not isinstance(destination.verify, bool):
        raise ValueError("verify must be true or false")

    if destination.transport == "file":
        if not destination.path:
            raise ValueError("a file destination needs a path")
        size = destination.max_size_mb
        if isinstance(size, bool) or not isinstance(size, (int, float)) or size <= 0:
            raise ValueError("max_size_mb must be a number above 0")
        count = destination.backup_count
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise ValueError("backup_count must be a whole number, 0 or more")
        return destination

    if not destination.host.strip():
        raise ValueError(f"a {destination.transport} destination needs a host")
    destination.host = destination.host.strip()
    port = destination.port
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError("port must be a whole number")
    if port == 0:
        destination.port = SIEM_DEFAULT_PORTS[destination.transport]
    elif not 1 <= port <= 65535:
        raise ValueError(f"port must be between 1 and 65535, not {port}")
    if destination.transport != "tls" and (
        destination.ca_file or destination.client_cert or destination.client_key
    ):
        raise ValueError("ca_file, client_cert and client_key only apply to the tls transport")
    if destination.client_key and not destination.client_cert:
        raise ValueError("client_key needs a client_cert")
    return destination


def parse_siem_destinations(entries: Any) -> Tuple[List[SiemDestinationConfig], List[str]]:
    """Checks siem.destinations (the raw list from config.yaml) and returns
    (the valid destinations, one error message per invalid one). An invalid
    destination is only skipped, never fatal -- the caller logs the errors
    at startup. Names must be unique; a later duplicate is skipped."""
    # imported here: src/notifications.py imports this module
    from src.notifications import SEVERITY_LEVELS

    if entries is None:
        return [], []
    if not isinstance(entries, list):
        return [], ["siem.destinations must be a list of destinations"]

    destinations: List[SiemDestinationConfig] = []
    errors: List[str] = []
    names = set()
    for index, entry in enumerate(entries, start=1):
        label = f"siem destination #{index}"
        if isinstance(entry, dict) and isinstance(entry.get("name"), str) and entry["name"]:
            label = f"siem destination {entry['name']!r}"
        try:
            destination = _parse_siem_destination(entry, SEVERITY_LEVELS)
        except (TypeError, ValueError) as exc:
            errors.append(f"{label} is invalid and skipped: {exc}")
            continue
        if destination.name in names:
            errors.append(f"{label} is invalid and skipped: the name is already used")
            continue
        names.add(destination.name)
        destinations.append(destination)
    return destinations, errors


# a plugin name: what its file, module, state folder and event types are
# named after, so nothing else is ever allowed (see src/plugins/naming.py)
PLUGIN_NAME_PATTERN = re.compile(r"[a-z][a-z0-9_]{2,31}")
_PLUGIN_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
_PLUGIN_KEYS = {f.name for f in fields(PluginEntryConfig)}


def _parse_plugin_entry(entry: Any) -> PluginEntryConfig:
    """One plugins.load entry as a PluginEntryConfig. Raises ValueError
    with a readable reason if anything about it is wrong."""
    if not isinstance(entry, dict):
        raise ValueError("must be a mapping of settings")
    unknown = sorted(str(key) for key in entry if key not in _PLUGIN_KEYS)
    if unknown:
        raise ValueError(f"unknown setting(s) {unknown}")
    name = entry.get("name")
    if not isinstance(name, str) or not PLUGIN_NAME_PATTERN.fullmatch(name):
        raise ValueError(
            "name must be 3 to 32 lower-case letters, digits or underscores, starting with a letter"
        )
    settings = dict(entry)
    if settings.get("sha256") is None:
        settings["sha256"] = ""
    if settings.get("config") is None:
        settings["config"] = {}
    plugin = PluginEntryConfig(**settings)
    if not isinstance(plugin.sha256, str):
        raise ValueError("sha256 must be a string")
    plugin.sha256 = plugin.sha256.strip().lower()
    if plugin.sha256 and not _PLUGIN_SHA256_PATTERN.fullmatch(plugin.sha256):
        raise ValueError("sha256 must be 64 hexadecimal characters (see --plugins-hash)")
    if not isinstance(plugin.config, dict):
        raise ValueError("config must be a mapping of the plugin's own settings")
    for key in ("treat_as_critical", "allow_auto_block"):
        if not isinstance(getattr(plugin, key), bool):
            raise ValueError(f"{key} must be true or false")
    return plugin


def parse_plugin_entries(entries: Any) -> Tuple[List[PluginEntryConfig], List[str]]:
    """Checks plugins.load (the raw list from config.yaml) and returns (the
    valid entries, one error message per invalid one). An invalid entry is
    only skipped, never fatal -- the caller logs the errors at startup.
    Names must be unique; a later duplicate is skipped."""
    if entries is None:
        return [], []
    if not isinstance(entries, list):
        return [], ["plugins.load must be a list of plugins"]

    plugins: List[PluginEntryConfig] = []
    errors: List[str] = []
    names = set()
    for index, entry in enumerate(entries, start=1):
        label = f"plugin #{index}"
        if isinstance(entry, dict) and isinstance(entry.get("name"), str) and entry["name"]:
            label = f"plugin {entry['name'][:40]!r}"
        try:
            plugin = _parse_plugin_entry(entry)
        except (TypeError, ValueError) as exc:
            errors.append(f"{label} in plugins.load is invalid and skipped: {exc}")
            continue
        if plugin.name in names:
            errors.append(f"{label} in plugins.load is invalid and skipped: the name is already used")
            continue
        names.add(plugin.name)
        plugins.append(plugin)
    return plugins, errors


# plugins setting -> (smallest, largest) safe value; anything outside is
# clamped to the nearest end, like the live_stream limits below
PLUGINS_LIMITS: Dict[str, Tuple[int, int]] = {
    "max_events_per_second": (1, 10_000),
    "default_cooldown_seconds": (0, 86_400),
}
# the same for each plugins.load entry
PLUGIN_ENTRY_LIMITS: Dict[str, Tuple[float, float]] = {
    "max_avg_ms_per_packet": (0.01, 1000.0),
    "max_errors": (1, 10_000),
    "error_window_seconds": (1, 86_400),
}


def _clamp_plugin_entry(plugin: PluginEntryConfig) -> List[str]:
    """Clamps one entry's circuit breaker settings in place, returning one
    warning per value changed. A value that isn't a number at all (or not
    a whole number for the counts) is reset to its default."""
    warnings: List[str] = []
    defaults = PluginEntryConfig(name=plugin.name)
    for name, (low, high) in PLUGIN_ENTRY_LIMITS.items():
        value = getattr(plugin, name)
        whole = name != "max_avg_ms_per_packet"
        allowed = (int,) if whole else (int, float)
        if isinstance(value, bool) or not isinstance(value, allowed) or value != value:
            default = getattr(defaults, name)
            kind = "a whole number" if whole else "a number"
            warnings.append(f"plugin {plugin.name!r}: {name} must be {kind}, not {value!r}; using {default}")
            setattr(plugin, name, default)
            continue
        clamped = min(max(value, low), high)
        if clamped != value:
            warnings.append(f"plugin {plugin.name!r}: {name} must be from {low:g} to {high:g}, not {value}; "
                            f"using {clamped:g}")
            setattr(plugin, name, int(clamped) if whole else float(clamped))
    return warnings


def validate_plugins(settings: PluginsConfig) -> Tuple[List[PluginEntryConfig], List[str]]:
    """Checks the plugins section: clamps unsafe values in place and
    parses plugins.load. Returns (the valid entries, one warning or error
    per problem); an invalid entry is skipped, everything else is fixed up
    and kept. A bad enabled or require_hash value fails safe: plugins off,
    hashes required."""
    problems: List[str] = []
    defaults = PluginsConfig()
    if not isinstance(settings.enabled, bool):
        problems.append(f"plugins.enabled must be true or false, not {settings.enabled!r}; using false")
        settings.enabled = False
    if not isinstance(settings.require_hash, bool):
        problems.append(f"plugins.require_hash must be true or false, not {settings.require_hash!r}; using true")
        settings.require_hash = True
    if not isinstance(settings.directory, str) or not settings.directory.strip():
        problems.append(f"plugins.directory must be a folder name, not {settings.directory!r}; "
                        f"using {defaults.directory}")
        settings.directory = defaults.directory
    for name, (low, high) in PLUGINS_LIMITS.items():
        value = getattr(settings, name)
        if isinstance(value, bool) or not isinstance(value, int):
            default = getattr(defaults, name)
            problems.append(f"plugins.{name} must be a whole number, not {value!r}; using {default}")
            setattr(settings, name, default)
            continue
        clamped = min(max(value, low), high)
        if clamped != value:
            problems.append(f"plugins.{name} must be from {low} to {high}, not {value}; using {clamped}")
            setattr(settings, name, clamped)
    entries, errors = parse_plugin_entries(settings.load)
    problems.extend(errors)
    for entry in entries:
        problems.extend(_clamp_plugin_entry(entry))
    return entries, problems


def check_ipv6_config(config: Config) -> List[str]:
    """Resets ipv6 settings that can't be used to their defaults, returning
    one warning per setting reset (main.py logs them at startup). Only
    aggregate_prefix_length needs this: any other bad value fails the way
    the other detector sections' bad values do."""
    warnings: List[str] = []
    length = config.ipv6.aggregate_prefix_length
    if isinstance(length, bool) or not isinstance(length, int) or not 1 <= length <= 128:
        default = Ipv6Config().aggregate_prefix_length
        warnings.append(
            f"ipv6.aggregate_prefix_length must be a whole number from 1 to 128, not {length!r}; "
            f"using {default}"
        )
        config.ipv6.aggregate_prefix_length = default
    return warnings


# live_stream setting -> (smallest, largest) safe value. Anything outside is
# clamped to the nearest end; poll_interval_ms has the documented 250 ms
# floor so the poller can never hammer the database.
LIVE_STREAM_LIMITS: Dict[str, Tuple[int, int]] = {
    "poll_interval_ms": (250, 60_000),
    "heartbeat_seconds": (5, 300),
    "max_clients": (1, 1000),
    "max_clients_per_user": (1, 1000),
    "max_clients_per_ip": (1, 1000),
    "client_queue_size": (10, 10_000),
    "max_events_per_second": (1, 1000),
    "batch_size": (1, 1000),
    "replay_on_connect": (0, 200),
    "session_recheck_seconds": (1, 3600),
}


def validate_live_stream(settings: LiveStreamConfig) -> List[str]:
    """Clamps unsafe live_stream values in place, returning one warning per
    value changed. A value that isn't a whole number at all (or enabled
    that isn't true/false) is reset to its default instead."""
    warnings: List[str] = []
    defaults = LiveStreamConfig()
    if not isinstance(settings.enabled, bool):
        warnings.append(
            f"live_stream.enabled must be true or false, not {settings.enabled!r}; using {defaults.enabled}"
        )
        settings.enabled = defaults.enabled
    for name, (low, high) in LIVE_STREAM_LIMITS.items():
        value = getattr(settings, name)
        if isinstance(value, bool) or not isinstance(value, int):
            default = getattr(defaults, name)
            warnings.append(f"live_stream.{name} must be a whole number, not {value!r}; using {default}")
            setattr(settings, name, default)
            continue
        clamped = min(max(value, low), high)
        if clamped != value:
            warnings.append(f"live_stream.{name} must be from {low} to {high}, not {value}; using {clamped}")
            setattr(settings, name, clamped)
    # a new client's replay has to fit into its own queue
    if settings.replay_on_connect > settings.client_queue_size:
        warnings.append(
            f"live_stream.replay_on_connect ({settings.replay_on_connect}) is larger than "
            f"client_queue_size; using {settings.client_queue_size}"
        )
        settings.replay_on_connect = settings.client_queue_size
    return warnings


def check_live_stream_config(config: Config) -> List[str]:
    """validate_live_stream() for config.live_stream; the dashboard logs
    the warnings when it starts (see create_app in src/web.py)."""
    return validate_live_stream(config.live_stream)


# incidents setting -> (smallest, largest) safe value, clamped like the
# live_stream limits above
INCIDENTS_LIMITS: Dict[str, Tuple[int, int]] = {
    "window_seconds": (10, 86_400),
    "idle_close_seconds": (60, 30 * 86_400),
    "max_open_incidents": (10, 100_000),
    "max_events_per_incident": (10, 100_000),
    "pivot_window_seconds": (0, 7 * 86_400),
    "keep_days": (0, 3650),
}
INCIDENT_NOTIFICATION_LIMITS: Dict[str, Tuple[int, int]] = {
    "cooldown_seconds": (0, 86_400),
}
INCIDENT_SEVERITIES = ("low", "medium", "high", "critical")


def _clamp_whole_numbers(section: str, settings: Any, defaults: Any, limits: Dict[str, Tuple[int, int]]) -> List[str]:
    """Clamps each of limits' whole-number settings in place, returning one
    warning per value changed; a value that isn't a whole number is reset
    to its default."""
    warnings: List[str] = []
    for name, (low, high) in limits.items():
        value = getattr(settings, name)
        if isinstance(value, bool) or not isinstance(value, int):
            default = getattr(defaults, name)
            warnings.append(f"{section}.{name} must be a whole number, not {value!r}; using {default}")
            setattr(settings, name, default)
            continue
        clamped = min(max(value, low), high)
        if clamped != value:
            warnings.append(f"{section}.{name} must be from {low} to {high}, not {value}; using {clamped}")
            setattr(settings, name, clamped)
    return warnings


def _check_flag(section: str, settings: Any, name: str, default: bool) -> List[str]:
    """Resets a true/false setting that is anything else to its default."""
    value = getattr(settings, name)
    if isinstance(value, bool):
        return []
    setattr(settings, name, default)
    return [f"{section}.{name} must be true or false, not {value!r}; using {str(default).lower()}"]


def _check_stage_overrides(settings: IncidentsConfig) -> List[str]:
    """Keeps the stage_overrides entries that map an event type name to a
    known stage, dropping (and reporting) the rest."""
    # imported here: src/incidents/stages.py has no imports of its own,
    # this just keeps the incidents package out of config's import time
    from src.incidents.stages import STAGES

    overrides = settings.stage_overrides
    if not isinstance(overrides, dict):
        settings.stage_overrides = {}
        return [f"incidents.stage_overrides must be a mapping, not {type(overrides).__name__}; ignoring it"]
    warnings: List[str] = []
    kept: Dict[str, str] = {}
    for event_type, stage in overrides.items():
        if not isinstance(event_type, str) or not event_type.strip():
            warnings.append(f"incidents.stage_overrides: {event_type!r} is not an event type; ignoring it")
        elif not isinstance(stage, str) or stage not in STAGES:
            warnings.append(f"incidents.stage_overrides: {stage!r} for {event_type} is not one of "
                            f"{list(STAGES)}; ignoring it")
        else:
            kept[event_type] = stage
    settings.stage_overrides = kept
    return warnings


def validate_incidents(settings: IncidentsConfig) -> List[str]:
    """Clamps unsafe incidents values in place, returning one warning per
    value changed. Bad true/false values fall back to their defaults; an
    unknown min_severity falls back to "high"."""
    defaults = IncidentsConfig()
    warnings: List[str] = []
    for name in ("enabled", "link_by_host", "siem_summary"):
        warnings.extend(_check_flag("incidents", settings, name, getattr(defaults, name)))
    warnings.extend(_clamp_whole_numbers("incidents", settings, defaults, INCIDENTS_LIMITS))
    warnings.extend(_check_stage_overrides(settings))
    notify = settings.notifications
    if not isinstance(notify, IncidentNotificationsConfig):
        warnings.append("incidents.notifications must be a mapping; using the defaults")
        settings.notifications = notify = IncidentNotificationsConfig()
    notify_defaults = IncidentNotificationsConfig()
    for name in ("enabled", "notify_on_escalation"):
        warnings.extend(_check_flag("incidents.notifications", notify, name, getattr(notify_defaults, name)))
    warnings.extend(_clamp_whole_numbers("incidents.notifications", notify, notify_defaults,
                                         INCIDENT_NOTIFICATION_LIMITS))
    level = notify.min_severity.lower() if isinstance(notify.min_severity, str) else None
    if level not in INCIDENT_SEVERITIES:
        warnings.append(f"incidents.notifications.min_severity must be one of {list(INCIDENT_SEVERITIES)}, "
                        f"not {notify.min_severity!r}; using {notify_defaults.min_severity}")
        level = notify_defaults.min_severity
    notify.min_severity = level
    return warnings


def check_incidents_config(config: Config) -> List[str]:
    """validate_incidents() for config.incidents; main.py logs the
    warnings at startup."""
    return validate_incidents(config.incidents)


# assets setting -> (smallest, largest) safe value, clamped like the
# incidents limits above
ASSETS_LIMITS: Dict[str, Tuple[int, int]] = {
    "learning_hours": (0, 24 * 90),
    "max_assets": (10, 100_000),
    "max_ips_per_asset": (1, 256),
    "max_services_per_asset": (1, 4096),
    "flush_interval_seconds": (1, 300),
    "online_threshold_minutes": (1, 1440),
    "stale_after_days": (1, 3650),
}
MAC_FLOOD_LIMITS: Dict[str, Tuple[int, int]] = {
    "max_new_macs": (1, 10_000),
    "window_seconds": (1, 3600),
}
_ASSETS_FLAGS = ("enabled", "alert_on_new_device", "alert_on_randomized_mac", "os_hints", "collect_hostnames",
                 "include_hostname_in_alerts")


def _check_text_list(section: str, settings: Any, name: str, default: List[str]) -> List[str]:
    """Keeps the text entries of a list setting; a single string becomes a
    one-item list, anything else is reported and replaced or dropped."""
    value = getattr(settings, name)
    if isinstance(value, str):
        value = [value]
    if value is None:
        value = []
    if not isinstance(value, list):
        setattr(settings, name, default)
        return [f"{section}.{name} must be a list, not {value!r}; using {default}"]
    kept = [entry.strip() for entry in value if isinstance(entry, str) and entry.strip()]
    setattr(settings, name, kept)
    dropped = len(value) - len(kept)
    return [f"{section}.{name}: ignoring {dropped} entries that are not text"] if dropped else []


def _check_local_networks(settings: AssetsConfig) -> List[str]:
    """Keeps the local_networks entries that are networks. "Everything"
    (a /0) is refused: it would file every remote host as a local device."""
    from src.addresses import parse_network

    warnings = _check_text_list("assets", settings, "local_networks", [])
    kept: List[str] = []
    for entry in settings.local_networks:
        network = parse_network(entry)
        if network is None or network.prefixlen == 0:
            warnings.append(f"assets.local_networks: {entry!r} is not a usable network; ignoring it")
        else:
            kept.append(str(network))
    settings.local_networks = kept
    return warnings


def validate_assets(settings: AssetsConfig) -> List[str]:
    """Clamps unsafe assets values in place, returning one warning per
    value changed. Bad true/false values fall back to their defaults, an
    unknown new_device_severity to "medium"."""
    defaults = AssetsConfig()
    warnings: List[str] = []
    for name in _ASSETS_FLAGS:
        warnings.extend(_check_flag("assets", settings, name, getattr(defaults, name)))
    warnings.extend(_clamp_whole_numbers("assets", settings, defaults, ASSETS_LIMITS))
    flood = settings.mac_flood
    if not isinstance(flood, MacFloodConfig):
        warnings.append("assets.mac_flood must be a mapping; using the defaults")
        settings.mac_flood = flood = MacFloodConfig()
    flood_defaults = MacFloodConfig()
    warnings.extend(_check_flag("assets.mac_flood", flood, "enabled", flood_defaults.enabled))
    warnings.extend(_clamp_whole_numbers("assets.mac_flood", flood, flood_defaults, MAC_FLOOD_LIMITS))
    severity = settings.new_device_severity
    level = severity.strip().lower() if isinstance(severity, str) else None
    if level not in INCIDENT_SEVERITIES:
        warnings.append(f"assets.new_device_severity must be one of {list(INCIDENT_SEVERITIES)}, "
                        f"not {severity!r}; using {defaults.new_device_severity}")
        level = defaults.new_device_severity
    settings.new_device_severity = level
    warnings.extend(_check_local_networks(settings))
    warnings.extend(_check_text_list("assets", settings, "oui_paths", defaults.oui_paths))
    return warnings


def check_assets_config(config: Config) -> List[str]:
    """validate_assets() for config.assets; main.py logs the warnings at
    startup."""
    return validate_assets(config.assets)


def load_config(path: str | Path | None) -> Config:
    """Loads config from the yaml file at `path`, defaults for anything
    that's missing. If path is None or just doesn't exist we don't error out,
    we just hand back the defaults -- makes it easy to run without a config
    file at all. NETSENTRY_* env vars (see _ENV_OVERRIDES) win over both
    the file and the defaults. Only raises if the file's there but isn't a
    proper yaml mapping (e.g. someone put a list at the top level, whatever).
    """
    config = Config()
    if path is not None:
        file_path = Path(path)
        if file_path.exists():
            with file_path.open("r", encoding="utf-8") as handle:
                raw = yaml.safe_load(handle) or {}

            if not isinstance(raw, dict):
                raise ValueError(f"Configuration file {file_path} must contain a YAML mapping")

            config = _merge_dataclass(config, copy.deepcopy(raw))

    _normalize_interfaces(config)
    _apply_env_overrides(config)
    return config
