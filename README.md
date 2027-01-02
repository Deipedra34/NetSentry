![NetSentry](docs/netsentry_banner.svg)

# NetSentry

[![CI](https://github.com/Deipedra34/NetSentry/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Deipedra34/NetSentry/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Deipedra34/NetSentry/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/Deipedra34/NetSentry/actions/workflows/codeql.yml)
[![Latest release](https://img.shields.io/github/v/release/Deipedra34/NetSentry?sort=semver)](https://github.com/Deipedra34/NetSentry/releases/latest)
[![License: MIT](https://img.shields.io/github/license/Deipedra34/NetSentry)](LICENSE)
[![Python 3.10 to 3.14](https://img.shields.io/badge/python-3.10%20%E2%80%93%203.14-blue)](#development-and-ci)

**NetSentry** is a lightweight, Python-based Network Intrusion Detection
System (NIDS). It watches live network traffic with [Scapy](https://scapy.net/),
detects common attack patterns in real time, logs them to a local SQLite
database, and surfaces them on a self-refreshing Flask dashboard.

> ⚠️ **Legal / ethical disclaimer**
>
> NetSentry captures and inspects live network traffic. **Only run it on
> networks and systems you own, or where you have explicit, documented
> authorization to monitor.** Capturing traffic on networks you do not
> control or lack permission to monitor may violate the law (e.g. wiretapping
> / computer misuse statutes) and the policies of your organization or ISP.
> This project is provided for educational and authorized security-testing
> purposes only. The authors and contributors accept no liability for misuse.

---

## Features

NetSentry ships with twelve independent detectors, each individually
configurable and individually toggleable:

| Detector | What it catches | Signal |
|---|---|---|
| **Port Scan** | A single IP probing many distinct ports in a short window | ≥ *N* distinct destination ports from one source IP within *T* seconds |
| **ARP Spoofing** | ARP cache poisoning / MITM setup | One IP address observed bound to more than one MAC address |
| **SYN Flood / Basic DoS** | Volumetric TCP SYN flood | ≥ *N* SYN packets from one source IP within *T* seconds |
| **Traffic Anomaly** | General statistical spikes in traffic volume | Packets-per-window exceeding *X*× the rolling baseline average |
| **DNS Tunneling** | Data exfiltration / C2 hidden inside DNS queries | Long or high-entropy subdomains, an excessive per-IP query rate, and/or tunneling-friendly record types (TXT/NULL/CNAME) |
| **TLS/HTTPS Anomaly** | Malware/C2 traffic hidden inside TLS handshakes | A client JA3 fingerprint on a known-malicious blocklist, and/or a server certificate that's self-signed, expired, short-lived, or very recently issued |
| **ML Anomaly Detection** | Traffic patterns that don't fit any fixed threshold | An Isolation Forest / Random Forest model trained on your own captured traffic scores each source IP's packet rate, port/IP fan-out, packet size, protocol mix, and SYN ratio; **opt-in, disabled by default** -- needs a trained model first, see below |
| **Brute-Force Login Attempts** | Password guessing against SSH, RDP, FTP, Telnet, SMB, MySQL, PostgreSQL, VNC (and optionally HTTP/HTTPS) | ≥ *N* new TCP connection attempts (SYN only) from one source IP to one host:port within *T* seconds, or to many hosts/services at once (credential spraying) |
| **ICMP Flood / Ping Sweep** | ICMP echo floods, ping sweeps (host discovery / reconnaissance), and oversized pings | ≥ *N* ICMP echo requests from one source IP within *T* seconds (flood), echo requests to ≥ *N* distinct hosts within *T* seconds (sweep), and/or a single echo request over a size limit |
| **DHCP Starvation / Rogue DHCP Server** | Address-pool exhaustion attacks, and unauthorized DHCP servers handing out leases | DISCOVER/REQUEST messages for ≥ *N* distinct client MACs from one Ethernet source within *T* seconds (starvation), and/or an OFFER/ACK from a server that isn't trusted (rogue server) |
| **Beaconing (C2 Callbacks)** | Malware checking in with its command-and-control server at regular intervals | ≥ *N* new connections from one host to the same destination IP and port whose intervals are nearly constant (coefficient of variation ≤ a jitter threshold), tolerating missed beats and the odd outlier |
| **Data Exfiltration** | An internal host sending an abnormally large amount of data to external destinations | Outbound volume from one internal host within *T* seconds above a total limit, above a per-destination limit, far above what it receives (out/in ratio), and/or far above its own learned baseline |

Every detected event is persisted with a timestamp, source IP, event type,
and a human-readable details string, and is immediately visible on the live
dashboard. It can also be forwarded to Splunk, Elastic, Wazuh, Graylog or any
syslog collector as RFC 5424 syslog, CEF or JSON (see
[SIEM and Syslog Forwarding](#siem-and-syslog-forwarding)).

Events of the same attacker are grouped into scored incidents with a
timeline (see [Incident Correlation](#incident-correlation)).

NetSentry also keeps a list of the devices on the monitored segment,
without ever sending a packet, and raises an event for a new one and for
MAC floods (see [Device Discovery](#device-discovery)).

You can add detectors of your own as small Python plugins, off by default
(see [Plugins](#plugins)).

---

## Architecture

```mermaid
flowchart LR
    subgraph Capture
        NIC["Network Interface"] --> Sniffer["sniffer.py\n(Scapy sniff loop)"]
    end

    Sniffer -->|"PacketInfo"| Engine["engine.py\nDetectionEngine"]

    subgraph Detectors["detectors.py"]
        PS["PortScanDetector"]
        ARP["ArpSpoofDetector"]
        DOS["DosDetector"]
        ANOM["TrafficAnomalyDetector"]
        DNS["DNSTunnelDetector"]
        TLS["TLSAnomalyDetector"]
        ML["MLAnomalyDetector"]
        BF["BruteForceDetector"]
        ICMP["ICMPDetector"]
        DHCP["DHCPDetector"]
        BEACON["BeaconingDetector"]
        EXFIL["ExfiltrationDetector"]
    end

    Engine --> PS
    Engine --> ARP
    Engine --> DOS
    Engine --> ANOM
    Engine --> DNS
    Engine --> TLS
    Engine --> ML
    Engine --> BF
    Engine --> ICMP
    Engine --> DHCP
    Engine --> BEACON
    Engine --> EXFIL

    PS -->|"Event"| DB[("SQLite\nnetsentry.db")]
    ARP -->|"Event"| DB
    DOS -->|"Event"| DB
    ANOM -->|"Event"| DB
    DNS -->|"Event"| DB
    TLS -->|"Event"| DB
    ML -->|"Event"| DB
    BF -->|"Event"| DB
    ICMP -->|"Event"| DB
    DHCP -->|"Event"| DB
    BEACON -->|"Event"| DB
    EXFIL -->|"Event"| DB

    Model[("data/ml_model.joblib\n(trained offline)")] -.loaded at startup.-> ML
    Train["scripts/train_ml_model.py"] -.saves.-> Model

    DB --> Web["Flask dashboard\n(web.py)"]
    Web -->|"HTTP :5000"| Browser["Browser\n(auto-refreshing table)"]

    Config["config.yaml"] -.thresholds.-> Engine
    CLI["main.py (argparse)"] -.starts.-> Sniffer
    CLI -.starts.-> Web
```

Design notes:

- **`sniffer.py`** is the *only* module that imports Scapy. It converts raw
  Scapy packets into a protocol-agnostic `PacketInfo` dataclass
  (`src/packet_info.py`).
- Detectors never see Scapy objects — they only consume `PacketInfo`, which
  makes them trivial to unit test with plain Python objects (no capture
  privileges needed to run the test suite). TLS fields work the same way DNS
  fields do: `src/tls_parser.py` extracts JA3 fingerprints and certificate
  info from raw TCP payloads, `sniffer.py` attaches the results to
  `PacketInfo`, and `TLSAnomalyDetector` only ever sees the parsed fields.
- The `DetectionEngine` (`src/engine.py`) fans each packet out to every
  active detector, persists any resulting `Event` objects to SQLite via
  `src/database.py`, and logs them.
- The Flask app (`src/web.py`) is a thin read-only layer over the same
  SQLite database; the dashboard page polls `/api/events`, `/api/stats`,
  `/api/stats/timeline` and `/api/stats/distribution` on an interval.
  Charts are drawn client-side with [Chart.js](https://www.chartjs.org/)
  (loaded from a CDN), so there's no frontend build step.

### Project layout

```
netsentry/
├── main.py                     # CLI entry point (argparse)
├── desktop_app.py               # Desktop launcher (native window via pywebview)
├── Start NetSentry.bat          # Windows double-click launcher (no terminal needed)
├── config.yaml                 # Threshold / runtime configuration
├── requirements.txt
├── requirements-desktop.txt     # Extra dep (pywebview) for desktop_app.py
├── Dockerfile                  # Container image (see "Docker" below)
├── docker-compose.yml          # One-command Docker setup
├── docker/
│   ├── entrypoint.sh             # Fixes volume ownership, drops to non-root
│   └── healthcheck.py            # Container HEALTHCHECK (pings /healthz)
├── scripts/
│   └── train_ml_model.py         # Offline trainer for MLAnomalyDetector's model
├── benchmarks/                   # Performance benchmarks, not shipped (see "Performance")
│   ├── traffic.py                # Seeded synthetic traffic profiles
│   ├── runner.py, stats.py       # Repetitions, timing and statistics
│   ├── compare.py                # Comparing two result files
│   └── suites/                   # One module per area: parser, detectors, pipeline, ...
├── src/
│   ├── config.py                # Typed config dataclasses + YAML loader
│   ├── packet_info.py            # Protocol-agnostic packet representation
│   ├── sniffer.py                # Scapy capture + packet parsing
│   ├── engine.py                 # Wires detectors + database together
│   ├── database.py               # SQLite event storage
│   ├── logging_config.py         # Console + rotating file logging
│   ├── detectors.py              # Detector interface + all twelve detectors
│   ├── tls_parser.py             # Minimal TLS handshake parsing (JA3 + certs)
│   ├── ml_features.py            # Per-source-IP traffic feature extraction
│   ├── notifications.py          # Discord / Telegram / email / Slack / Teams alert dispatch
│   ├── webhooks/                 # Slack + Teams channels (see "Slack and Microsoft Teams Notifications")
│   │   ├── urls.py               # Webhook URL checks (https, hosts, SSRF) + masking
│   │   ├── sanitize.py           # Mention/link/markup neutralization for chat text
│   │   ├── style.py              # Severity colors and emoji
│   │   ├── alert.py              # The alert a chat message is built from
│   │   ├── http.py               # POST with timeouts and bounded Retry-After retries
│   │   ├── channel.py            # Shared channel logic: checks, background delivery, failures
│   │   ├── slack.py              # Slack Block Kit message + channel
│   │   └── teams.py              # Teams Adaptive Card message + channel
│   ├── pcap_export.py            # Auto .pcap export of critical-event traffic
│   ├── threat_intel.py           # AbuseIPDB / VirusTotal source IP lookups
│   ├── geoip.py                  # Offline GeoIP (country/city/ASN) lookups
│   ├── reports/                  # PDF summary reports (see "Reports")
│   │   ├── data.py               # Report periods + read-only report queries
│   │   ├── pdf.py                # reportlab layout: tables + charts
│   │   ├── generator.py          # Collect, render and write a report
│   │   └── scheduler.py          # Scheduled daily/weekly reports + rotation
│   ├── siem/                     # SIEM / syslog forwarding (see "SIEM and Syslog Forwarding")
│   │   ├── normalize.py          # Event -> one stable, sanitized field set
│   │   ├── sanitize.py           # Control characters, length limits, per-format escaping
│   │   ├── severity.py           # NetSentry -> syslog / CEF / numeric severity
│   │   ├── formatting.py         # Shared format settings + message size limit
│   │   ├── rfc5424.py            # RFC 5424 syslog formatter
│   │   ├── cef.py                # CEF formatter
│   │   ├── json_format.py        # NDJSON formatter, with an ECS option
│   │   ├── transports.py         # UDP, TCP (octet counting) and TLS transports
│   │   ├── file_output.py        # Rotating file output for log shippers
│   │   ├── sender.py             # Per-destination queue + background sender, backoff
│   │   └── dispatcher.py         # SiemForwarder: engine hook, --siem-test, status
│   ├── auth.py                   # Dashboard accounts: hashing, sessions, CSRF, roles
│   ├── incidents/                # Incident correlation (see "Incident Correlation")
│   │   ├── stages.py, scoring.py # Event type -> stage, and the score
│   │   ├── actors.py             # Whose incident an event belongs to
│   │   ├── correlator.py         # Events -> incidents, bounded and deterministic
│   │   ├── store.py, models.py   # The incident tables
│   │   ├── service.py, lease.py  # Engine hook; one correlator per database
│   │   ├── notify.py             # Which changes are announced
│   │   ├── rebuild.py            # Recomputing incidents from stored events
│   │   ├── analyst.py            # Status and notes, audited
│   │   └── web.py, cli.py        # Pages and API; the incident commands
│   ├── assets/                   # Device inventory (see "Device Discovery")
│   │   ├── networks.py, mac.py   # What is local; MAC addresses
│   │   ├── inventory.py          # Packets -> devices, bounded
│   │   ├── os_hints.py           # OS guesses, with os_signatures.yaml
│   │   ├── events.py             # NEW_DEVICE and MAC_FLOODING
│   │   ├── store.py, models.py   # The device tables
│   │   ├── service.py            # Engine hook; one writer per database
│   │   ├── admin.py, context.py  # State, label and note; names next to addresses
│   │   ├── oui.py, oui_update.py # Vendor names, and the --update-oui download
│   │   └── web.py, cli.py, export.py  # Pages and API; the device commands; CSV
│   ├── block_management.py       # Manual block/unblock, safety rules, audit log
│   ├── web.py                    # Flask app, JSON API, login, self-signed TLS setup
│   └── templates/
│       ├── dashboard.html
│       ├── auth_base.html         # Shared layout for the pages below
│       ├── login.html
│       ├── admin_users.html       # Admin-only user management
│       ├── blocks.html            # Blocked IPs management (active, history, audit log)
│       ├── incidents.html         # Incident list
│       ├── incident.html          # One incident
│       ├── devices.html           # Device list
│       ├── device.html            # One device
│       └── setup_required.html    # Shown until the first admin exists
├── data/
│   ├── oui.csv                   # IEEE vendor registry (not shipped, see "Device Discovery")
│   ├── ja3_blocklist.txt         # User-supplied JA3 threat intel (empty by default)
│   ├── ml_model.joblib           # Trained MLAnomalyDetector model (not shipped, see below)
│   ├── secret_key                # Session signing key (created on first start, not shipped)
│   └── GeoLite2-City.mmdb        # GeoIP database (not shipped, see "GeoIP Enrichment")
└── tests/
    ├── conftest.py                # Shared fixtures / mock packet builder
    ├── test_port_scan.py
    ├── test_arp_spoof.py
    ├── test_dos_detect.py
    ├── test_traffic_anomaly.py
    ├── test_dns_tunnel.py
    ├── test_tls_anomaly.py
    ├── test_ml_anomaly.py
    ├── test_brute_force.py
    ├── test_icmp.py
    ├── test_dhcp.py
    ├── test_beaconing.py
    ├── test_exfiltration.py
    ├── test_database.py
    ├── test_config.py
    ├── test_sniffer.py
    ├── test_engine.py
    ├── test_notifications.py
    ├── test_pcap_export.py
    ├── test_threat_intel.py
    ├── test_geoip.py
    ├── test_report_periods.py
    ├── test_report_data.py
    ├── test_report_optional_data.py
    ├── test_report_pdf.py
    ├── test_report_cli.py
    ├── test_report_web.py
    ├── test_report_scheduler.py
    ├── test_web_app.py
    ├── auth_helpers.py             # Shared helpers for the auth tests
    ├── test_users_db.py
    ├── test_auth_passwords.py
    ├── test_auth_accounts.py
    ├── test_auth_secret_key.py
    ├── test_auth_limiter.py
    ├── test_auth_csrf.py
    ├── test_web_login.py
    ├── test_web_access.py
    ├── test_web_admin.py
    ├── test_user_cli.py
    ├── test_startup_warnings.py
    ├── test_block_db.py
    ├── test_block_validation.py
    ├── test_block_safety.py
    ├── test_block_manager.py
    ├── test_web_blocks.py
    ├── test_web_blocks_page.py
    ├── test_block_cli.py
    ├── test_block_restart.py
    ├── siem_helpers.py             # Local test collectors + throwaway certificates
    ├── test_siem_config.py
    ├── test_siem_sanitize.py
    ├── test_siem_severity.py
    ├── test_siem_normalize.py
    ├── test_siem_rfc5424.py
    ├── test_siem_cef.py
    ├── test_siem_json.py
    ├── test_siem_transports.py
    ├── test_siem_sender.py
    ├── test_siem_file_output.py
    ├── test_siem_dispatcher.py
    ├── test_siem_engine.py
    ├── test_siem_cli.py
    ├── test_siem_web.py
    ├── test_chat_config.py
    ├── test_webhook_urls.py
    ├── test_webhook_masking.py
    ├── test_webhook_sanitize.py
    ├── test_webhook_style.py
    ├── test_webhook_http.py
    ├── test_webhook_slack_builder.py
    ├── test_webhook_slack_sender.py
    ├── test_webhook_teams_builder.py
    ├── test_webhook_teams_sender.py
    ├── test_webhook_dispatcher.py
    └── test_notify_cli.py
```

---

## Installation

There are two ways to run NetSentry:

- **Natively** (below) — a Python virtualenv on your machine. Works on
  Linux, macOS, and Windows, and is the way to go for live capture on
  Windows/macOS.
- **Docker** — one `docker compose up -d` and you're done, no Python setup
  needed. Full live capture works on Linux hosts; see [Docker](#docker) for
  the details and platform caveats.

### Native installation

Requires **Python 3.10+**.

```bash
git clone <this-repo-url>
cd netsentry
python -m venv .venv
source .venv/bin/activate        # Windows (PowerShell): .venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

> **Windows PowerShell users:** if `Activate.ps1` fails with
> `running scripts is disabled on this system`, that's PowerShell's execution
> policy blocking it. Fix it for just the current window with:
> ```powershell
> Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
> .venv\Scripts\Activate.ps1
> ```
> `-Scope Process` only affects that terminal session — nothing system-wide
> changes, and it resets once you close the window.

Live packet capture additionally requires:

- **Linux/macOS**: `libpcap` (usually preinstalled) and root privileges
  (`sudo`), or the `CAP_NET_RAW`/`CAP_NET_ADMIN` capabilities on the Python
  interpreter.
- **Windows**: [Npcap](https://npcap.com/) installed, and running your shell
  as Administrator.

You do **not** need any of the above to run the test suite or browse the
dashboard against an existing database — only to capture live traffic.

---

## Docker

NetSentry ships with a `Dockerfile` and a `docker-compose.yml`, so it can
run with a single command and no local Python setup.

### Quick start

From the project root:

```bash
docker compose up -d
```

The first run builds the image; after that it starts in seconds. This
captures on the host's default network interface with every enabled
detector and serves the dashboard alongside it. Open
**https://localhost:5000** (or `https://<host-ip>:5000` from another machine
on your network) and sign in with the `web.username`/`web.password` from
`config.yaml` — the same self-signed-certificate warning described under
[Dashboard access](#dashboard-access) applies.

To capture on specific interface(s), set `NETSENTRY_INTERFACES`
(space-separated for several at once — same as `-i` on a native run),
either inline or in a `.env` file next to `docker-compose.yml`:

```bash
NETSENTRY_INTERFACES="eth0 wlan0" docker compose up -d
```

Left empty (the default), Scapy picks the host's default interface.

### Logs, stopping, and restarting

```bash
docker compose logs -f      # follow the live output (alerts show up here too)
docker compose stop         # stop it, keep the container
docker compose down         # stop and remove the container (volumes stay on disk)
```

`docker compose ps` shows the container's health status, based on a
built-in healthcheck that pings the dashboard's `/healthz` endpoint.

### Editing the configuration

`config.yaml` is mounted read-only into the container, so there's no
rebuild needed to change thresholds, detectors, credentials, notifications,
etc. Edit `config.yaml` on the host, then:

```bash
docker compose restart
```

A few settings are overridden inside the container through environment
variables (set in the `Dockerfile`, and changeable via `environment:` in
`docker-compose.yml`):

| Variable | Container value | Why |
|---|---|---|
| `NETSENTRY_WEB_HOST` | `0.0.0.0` | Serve the dashboard beyond the container's own loopback (overrides `web.host`) |
| `NETSENTRY_DATABASE_PATH` | `data/netsentry.db` | Keep the database in the persisted `data/` volume (overrides `database.path`) |
| `NETSENTRY_LOG_FILE` | `logs/netsentry.log` | Keep the log file in the persisted `logs/` volume (overrides `logging.file`) |

With host networking, `0.0.0.0` means the dashboard is reachable from your
whole network, not just the host itself — keep `web.username`/`web.password`
set, or set `NETSENTRY_WEB_HOST: 127.0.0.1` to keep it local-only.

Auto-block is always forced into dry-run mode in the container
(`--auto-block-dry-run` in the compose `command`), regardless of
`config.yaml`. With host networking, a live auto-block would change the
**host's** firewall rules — read [Automatic Blocking](#automatic-blocking)
and the warning in `docker-compose.yml` before changing that.

### Volume layout

Everything that should survive a container rebuild lives in bind-mounted
folders next to `docker-compose.yml`. Missing folders are created on first
start, so a fresh clone works as-is.

| Host path | Container path | What lives there |
|---|---|---|
| `./data/` | `/app/data` | SQLite database (`netsentry.db`: events, blocked IPs, threat-intel cache), trained ML model (`ml_model.joblib`), JA3 blocklist (`ja3_blocklist.txt`), GeoIP databases (`*.mmdb`) |
| `./captures/` | `/app/captures` | PCAP exports (when `pcap_export` is enabled) |
| `./reports/` | `/app/reports` | PDF reports: scheduled ones (when `reports.enabled` is on) and `--report` output |
| `./logs/` | `/app/logs` | Rotating log file (`netsentry.log`) |
| `./config.yaml` | `/app/config.yaml` (read-only) | Configuration |

### Capabilities

The compose file grants the container two Linux capabilities instead of
running it `--privileged`:

- **`NET_RAW`** — needed to open the raw sockets Scapy captures packets with.
- **`NET_ADMIN`** — needed for interface-level network operations (and for
  firewall changes, should live auto-blocking ever be enabled).

NetSentry itself doesn't run as root inside the container: the entrypoint
starts as root only to fix ownership of the bind-mounted folders, then drops
to an unprivileged `netsentry` user and passes those two capabilities on to
it. Dashboard-only mode (`--web-only`) needs neither capability.

### Platform note: Linux vs. Windows/macOS

- **Linux:** fully supported. `network_mode: host` puts the container
  directly on the host's network stack, so NetSentry sees the host's real
  interfaces and traffic.
- **Windows/macOS (Docker Desktop):** Docker runs inside a lightweight VM,
  so "host" networking means *the VM's* network, not your physical
  machine's. The container can run the dashboard and process test/pcap
  data, but it **cannot sniff your machine's physical network
  interfaces**. Host networking also has to be turned on in Docker Desktop
  (Settings → Resources → Network → *Enable host networking*, Docker
  Desktop 4.34+) for `https://localhost:5000` to reach the dashboard;
  otherwise, add a `docker-compose.override.yml` that publishes the port
  instead:

  ```yaml
  services:
    netsentry:
      network_mode: bridge
      ports:
        - "5000:5000"
  ```

  **For live capture on Windows, run NetSentry natively** (with Npcap,
  see [Native installation](#native-installation)) instead of in Docker.

---

## Usage

### Desktop app (simplest option)

If you don't want to deal with flags, config edits, or a browser tab, run
NetSentry as a native desktop window instead.

**Windows, no terminal at all:** once you've done the one-time
`python -m venv .venv` + `pip install` setup from the
[Installation](#installation) section, just double-click
[`Start NetSentry.bat`](Start%20NetSentry.bat) in the project folder. It
installs the desktop-only dependency the first time it's needed, then
launches the app window in the background with no console window left open.
Right-click it → *Send to* → *Desktop (create shortcut)* if you want it to
behave like a normal app icon.

**From a terminal (any OS):**

```bash
pip install -r requirements-desktop.txt
python desktop_app.py
```

This starts capture (default interface, all enabled detectors) and the
dashboard together, then opens them in a real app window (via
[pywebview](https://pywebview.flowrl.com/)) instead of a browser tab — no
URL, no self-signed cert warning, no login prompt. Close the window to stop
everything. Same admin/root requirement as below applies for live capture.

```bash
python desktop_app.py -i "Ethernet"   # capture on a specific interface
python desktop_app.py --web-only       # just browse the existing db, no capture
```

> **Note:** the window is rendered with Microsoft Edge WebView2 (bundled
> with Windows 10/11) on Windows, or the system's native webview on
> Linux/macOS. If the window fails to open, make sure the
> [WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/)
> is installed (it usually already is).

Everything below this section describes the CLI (`main.py`), which is still
the way to go for scripting, servers, or exposing the dashboard to other
machines on the network.

### List available interfaces

```bash
python main.py --list-interfaces
```

### Capture traffic with every detector active

```bash
# Linux/macOS
sudo python main.py -i eth0

# Windows (run terminal as Administrator)
python main.py -i "Ethernet"
```

### Capture on multiple interfaces at once

Pass more than one name to `-i`/`--interface` to capture on several
interfaces simultaneously -- useful for monitoring both a wired and wireless
interface, or several VLAN sub-interfaces, at once. Every interface feeds
the same detectors and the same dashboard; nothing else changes.

```bash
sudo python main.py -i eth0 wlan0
```

This can also be set in `config.yaml` instead of (or as a default for) the
CLI flag -- see [Configuration](#configuration) below. The CLI flag, when
given, always takes precedence over `config.yaml`'s `interfaces`.

### Capture + live dashboard together

```bash
sudo python main.py -i eth0 --web
```

Then open the dashboard in a browser at the `host`/`port` configured under
`web` in `config.yaml` (defaults to `https://127.0.0.1:5000`). The table
and charts refresh automatically (interval configurable via
`web.refresh_interval`). New events also appear within about a second in the
**Live** panel (see [Live Event Stream](#live-event-stream)).

#### Dashboard charts

Above the events table, an **Activity** section shows two
[Chart.js](https://www.chartjs.org/) charts:

- **Events Over Time** — a stacked area chart of event counts per time
  bucket, one series per event type (served by `/api/stats/timeline`).
- **Events by Type** — a bar chart of total events per event type in the
  selected window (served by `/api/stats/distribution`).

The **1h / 24h / 7d** buttons switch the time range for both charts (1-minute,
hourly and 6-hourly buckets respectively; 24h is the default). Both endpoints
take the same `?range=1h|24h|7d` query parameter and return `400` for any
other value. Chart.js loads from cdnjs, so the charts need internet access in
the browser — without it the rest of the dashboard still works.

#### Dashboard access

The dashboard is served over HTTPS and protected with HTTP Basic Auth. The
credentials and TLS setting live in `config.yaml` under the `web` section:

```yaml
web:
  https: true
  username: admin
  password: "..."
```

Since the HTTPS certificate is self-signed (auto-generated on first run),
your browser will show a "connection is not private" / "not secure" warning
the first time you visit — this is expected. Click through it (e.g.
"Advanced" → "Proceed to 127.0.0.1") to reach the login prompt, then sign in
with the `username`/`password` from `config.yaml`.

To change the username or password, edit those two values in `config.yaml`
and restart the dashboard — no code changes needed. Auth is disabled if
`username`/`password` are left empty. Never commit real credentials to
version control.

For individual user accounts with a login page, session timeouts and
admin/viewer roles instead of one shared login, see
[Dashboard Authentication](#dashboard-authentication). Once that's enabled,
it replaces this Basic Auth.

### Only run specific detectors

```bash
sudo python main.py -i eth0 --detectors port_scan,dos
```

Valid detector names: `port_scan`, `arp_spoof`, `dos`, `traffic_anomaly`,
`dns_tunnel`, `tls_anomaly`, `brute_force`, `icmp`, `dhcp`, `beaconing`,
`exfiltration`.

### Browse an existing database without capturing

```bash
python main.py --web-only
```

### Use a custom config file

```bash
sudo python main.py -i eth0 -c my-config.yaml
```

### Full CLI reference

```bash
python main.py --help
```

```
-i, --interface       Network interface(s) to capture on (space-separated for multiple)
-c, --config          Path to YAML config file (default: config.yaml)
--detectors            Comma-separated detector names to enable
--bpf-filter            BPF filter for capture (default: "ip or ip6 or arp", or
                        "ip or arp" with ipv6.enabled: false)
--web                   Also start the dashboard alongside capture
--web-only              Only run the dashboard (no capture)
--list-interfaces       List available interfaces and exit
--auto-block-dry-run    Force auto_block dry-run mode, overriding config.yaml
--auto-block-live       Force auto_block live mode, overriding config.yaml
--version               Print version and exit
--report                daily | weekly | custom: write a PDF report and exit (no capture)
--from, --to            Start/end of a custom report (ISO date or date-time, local time)
--report-output         Write the report to this path instead of reports.output_dir
--create-user USERNAME  Create a dashboard account (with --role admin|viewer; password prompted)
--set-password USERNAME Set a new password for a dashboard account (prompted)
--list-users            List dashboard accounts
--set-role USERNAME ROLE, --disable-user / --enable-user / --delete-user USERNAME
                        Manage dashboard accounts (see "Dashboard Authentication")
--block IP              Block an IP or CIDR range and exit (with --duration MINUTES, --reason TEXT)
--unblock IP            Lift the block on an IP or CIDR range
--list-blocks           List the active blocks
--audit-log             Show the block management audit log (with --limit N, default 50)
--list-incidents        List incidents (with --status open|closed, --severity LEVEL, --limit N)
--show-incident ID      Show one incident with its score, stages and events
--set-incident-status ID STATUS
                        Set new, acknowledged, resolved or false_positive
--rebuild-incidents     Recompute every incident from the stored events (stop NetSentry first)
--list-devices          List devices, last seen first (with --state STATE, --limit N)
--show-device MAC       Show everything known about a device
--approve-device MAC    Approve a device, on every segment it was seen on
--approve-all-devices   Approve every unknown device
--export-devices PATH   Write every device to a new CSV file
--update-oui            Download the IEEE vendor registry to assets.oui_paths (uses the network)
--siem-test             Send a synthetic test event to every SIEM destination and exit (no capture)
--notify-test           Send a test notification to every enabled channel and exit (no capture)
--list-plugins          List configured plugins and unlisted plugin files, without importing any
--plugins-hash NAME     Print a plugin's SHA-256 pin for config.yaml
--check-plugins         Load every configured plugin, run its self-test and synthetic packets, and exit
--new-plugin NAME       Write a plugin skeleton to plugins.directory (never overwrites)
```

### Dashboard preview

```
+--------------------------------------------------------------------+
|  NetSentry — Live Dashboard                        ● updated 10:42 |
+--------------------------------------------------------------------+
|  Total Events: 12   Port Scans: 4   ARP: 2   SYN: 3   Anomaly: 3   |
+--------------------------------------------------------------------+
|  Activity                                         [1h] [24h] [7d]  |
|  Events Over Time (stacked area)   |  Events by Type (bars)       |
+--------------------------------------------------------------------+
| Timestamp           | Source IP     | Type            | Details    |
|----------------------|---------------|-----------------|------------|
| 2026-08-16T10:41:02Z | 192.168.1.50  | PORT_SCAN       | 22 ports…  |
| 2026-08-16T10:40:55Z | 192.168.1.77  | ARP_SPOOF       | 2 MACs…    |
+--------------------------------------------------------------------+
```

*(Replace this block with an actual screenshot: `docs/screenshot.png`, then
embed it here with `![NetSentry dashboard](docs/screenshot.png)`.)*

---

## Configuration

All thresholds live in `config.yaml`. Any key you omit falls back to the
built-in default — see `src/config.py` for the full set. Example:

```yaml
# Single interface (backward-compatible form):
interfaces: eth0

# Or capture on several at once (e.g. wired + wireless, or multiple VLANs):
# interfaces:
#   - eth0
#   - wlan0

port_scan:
  enabled: true
  port_threshold: 15   # distinct ports within the window to trigger
  time_window: 10       # seconds
  cooldown: 30           # seconds between repeat alerts per IP

dos:
  enabled: true
  syn_threshold: 100
  time_window: 5
  cooldown: 30

traffic_anomaly:
  enabled: true
  window_seconds: 10
  baseline_windows: 6
  multiplier: 3.0
  min_baseline_samples: 3

dns_tunnel:
  enabled: true
  max_subdomain_length: 50
  max_queries_per_minute: 60
  entropy_threshold: 3.5
  suspicious_query_types: ["TXT", "NULL", "CNAME"]
  cooldown: 60

tls_anomaly:
  enabled: true
  ja3_blocklist_path: "data/ja3_blocklist.txt"
  flag_self_signed: true
  flag_expired_certs: true
  flag_short_validity_days: 7
  flag_recently_issued_days: 2
  cooldown: 60

web:
  host: 127.0.0.1
  port: 5000
  refresh_interval: 5
```

---

## Dashboard Authentication

By default the dashboard has no user accounts: it's open on `127.0.0.1`, or
protected by the single shared `web.username`/`web.password` Basic Auth
login if you set one (see [Dashboard access](#dashboard-access)). For a
dashboard that other people (or other machines) can reach, turn on
**dashboard authentication** instead: individual user accounts, a login
page, sessions that time out, and two roles.

### Enabling it

1. In `config.yaml`, set `enabled: true` in the `auth` section (and keep
   `web.https: true` if the dashboard is reachable from the network):

   ```yaml
   auth:
     enabled: true
   ```

2. Create the first admin account from the CLI. NetSentry never ships a
   default account or default password. Until the first account exists,
   the dashboard refuses every request and only shows a page explaining
   this step, and the log says the same.

   ```bash
   # native install
   python main.py --create-user alice --role admin

   # Docker (inside the running container)
   docker compose exec netsentry python main.py --create-user alice --role admin
   ```

   You're asked for the password twice, at a hidden prompt. Passwords are
   never accepted as command-line arguments or environment variables,
   because those leak into shell history and process lists.

3. Restart NetSentry (only needed after changing `config.yaml`) and sign in
   at `/login`.

The user commands only need the database. They never start packet capture,
and they take effect right away, even while the dashboard is running.

```
--create-user USERNAME --role admin|viewer   Create an account (prompts for the password)
--set-password USERNAME                      Set a new password (prompts for it)
--list-users                                 List accounts, roles, status and last sign-in
--set-role USERNAME ROLE                     Change an account's role
--disable-user USERNAME                      Block an account without deleting it
--enable-user USERNAME                       Unblock it again
--delete-user USERNAME                       Delete an account
```

Usernames are 3 to 32 characters (letters, digits, dot, dash, underscore)
and case-insensitive (`Alice` and `alice` are the same account). Passwords
must be at least `auth.min_password_length` characters (12 by default) and
must not be the same as the username. Passwords are stored only as salted
scrypt hashes (via `werkzeug.security`) in the `users` table of the
existing SQLite database, and are never logged.

### Roles

| Role | Can do |
|---|---|
| `admin` | Everything a viewer can, plus user management at `/admin/users` (create users, reset passwords, change roles, disable/enable and delete accounts) and manual blocking at `/blocks` (block, unblock, change durations; see [Managing Blocked IPs](#managing-blocked-ips)) |
| `viewer` | Read-only: the dashboard, charts, events, blocked IPs (including the block history and audit log) and PDF report downloads |

A viewer who opens an admin page gets `403 Forbidden`. To keep someone able
to manage users, NetSentry refuses (in the CLI and on the dashboard) to
delete, disable or demote the **last enabled admin**. An admin also can't
delete or disable their own account from the dashboard.

Role and account changes apply on the next request. A disabled, deleted or
demoted user loses that access immediately, even with a live session.

### Sessions and lockout

```yaml
auth:
  enabled: false
  session_lifetime_minutes: 480 # absolute limit, sign in again after this
  idle_timeout_minutes: 60      # signed out after this long without a request
  max_failed_logins: 5          # failures per username or client IP...
  lockout_minutes: 15           # ...lock further attempts out for this long
  min_password_length: 12
  secret_key_path: "data/secret_key"
  cookie_secure: "auto"         # auto | true | false
```

- **Sessions** are Flask's signed session cookies. They hold only your user
  id, when the session started, when you were last active, and a CSRF
  token. Your role and account status are read from the database on every
  request. Both timeouts are checked on every request. The open dashboard
  polls the API every few seconds, so an open dashboard tab counts as
  activity and stays signed in until `session_lifetime_minutes`.
- **Cookies** are always `HttpOnly` and `SameSite=Lax`. `cookie_secure:
  auto` adds `Secure` whenever `web.https` is on. Use `"true"` if TLS is
  terminated by a reverse proxy in front of NetSentry.
- **Secret key**: the cookies are signed with a random 32-byte key that's
  created at `secret_key_path` on first start (permission `600` where the
  OS supports it) and reused afterwards, so sessions survive restarts. It's
  in `.gitignore`/`.dockerignore` and never logged. In Docker it lives in
  the mounted `data/` folder next to the database, so accounts and
  sessions survive container restarts. Deleting the file and restarting
  signs everyone out.
- **Failed logins** all get the same "Invalid username or password"
  message and take about as long whether or not the username exists, so
  neither reveals which usernames are valid. After `max_failed_logins`
  failures for one username, or from one client IP, within
  `lockout_minutes`, further attempts are refused until `lockout_minutes`
  have passed. The lockout always expires on its own, so nobody can lock an
  admin out permanently. The lockout counters are kept in memory (bounded
  in size) and reset when NetSentry restarts.
- **CSRF**: login, sign-out and every user management action require a
  per-session CSRF token. Sign-out is a POST, not a link.
- **Redirects**: `/login?next=...` only returns you to a path on the
  dashboard itself, never to another site.
- The dashboard also sends `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY` and `Referrer-Policy: same-origin`.

With auth enabled, every page and API endpoint requires a signed-in user.
API calls without a session get `401` with a JSON error body
(`{"error": "authentication required"}`), and pages redirect to `/login`.
The only public routes are `/login` and `/healthz`. `/healthz` returns
nothing but `{"status": "ok"}`, and stays public so the Docker
`HEALTHCHECK` and other uptime monitors keep working.

### TLS, the legacy Basic Auth, and the desktop app

- **TLS**: use `web.https: true` whenever the dashboard is reachable from
  other machines. Otherwise passwords and session cookies cross the
  network unencrypted. At startup NetSentry logs a warning when auth is
  enabled, TLS is off, and the dashboard listens beyond localhost. It also
  warns when the dashboard listens beyond localhost (for example `0.0.0.0`
  in Docker) while `auth.enabled` is false.
- **Legacy Basic Auth**: with `auth.enabled: false`, `web.username` /
  `web.password` keep working exactly as before. With `auth.enabled: true`,
  the session login takes over and Basic Auth is no longer used (a note is
  logged if both are configured).
- **Desktop app**: `desktop_app.py` always runs the dashboard without any
  login, whatever `auth` says. It only listens on the local machine and
  loads the page into its own native window.

### Forgotten admin password

If the only admin has forgotten their password, set a new one from the CLI
on the machine running NetSentry:

```bash
python main.py --set-password alice
# Docker:
docker compose exec netsentry python main.py --set-password alice
```

### What it does not do

Dashboard authentication protects the web dashboard, not the machine it runs on:

- No two-factor authentication.
- No self-service password reset by email. An admin resets passwords on
  the user management page, or anyone with shell access uses the CLI.
- No protection against someone with filesystem access to the machine:
  they can read the database and `secret_key`, create accounts with the
  CLI, or edit `config.yaml` to turn auth off.
- Sessions are signed cookies, not stored on the server. Signing out clears
  the cookie in your browser, and disabling or deleting an account cuts it
  off immediately. But a password reset doesn't end sessions that are
  already open. To end them, disable the account, or delete `secret_key`
  and restart to sign everyone out.
- Behind a reverse proxy, every request comes from the proxy's IP, so the
  per-IP lockout covers all clients together (the per-username lockout
  still works as usual).

---

## Live Event Stream

The dashboard's **Live** panel, above the events table, shows new events
within about a second of detection, newest on top, without reloading the
page. It works with `--web`, with `--web-only` next to a separate capture
process (it reads the same database), in Docker and in the desktop app.
Nothing to install: it uses Server-Sent Events (plain HTTP) and the
standard library, and it is on by default.

### What the panel shows

- One row per event: time, type, severity, source IP (with the country when
  [GeoIP](#geoip-enrichment) is on) and the details, cut short in the table
  with the full text when you hover over it. New rows are highlighted
  briefly, and severity uses the same colours as the notifications.
- At most 200 rows. Older rows drop off the bottom; the events table below
  still has everything.
- **Pause** stops adding rows and counts what arrives instead ("12 new
  events"); **Resume** or the counter shows them. **Clear view** empties
  the panel only, never the database.
- **Type** and **Severity** filters apply to the rows already shown and to
  new ones.
- A status indicator shows *live*, *connecting*, *reconnecting* or
  *offline*, and the time of the last event.
- The summary cards (event and incident counts) update as events arrive. The charts
  and the events table refresh at most once every five seconds while events
  keep coming, and while the stream is healthy the dashboard stops its
  periodic re-fetch of the events table (blocked IPs and SIEM status still
  refresh on the usual interval).

### Bursts, slow clients and gaps

- **Bursts**: each open dashboard gets at most `max_events_per_second`
  events per second. The rest of a burst is counted by event type and
  shown as one compact row ("1830 events suppressed ...", with the count
  per type). Those events are all in the database and in the events table;
  only the live view skips them.
- **Slow clients**: every client has its own queue of at most
  `client_queue_size` entries. When a browser can't keep up, the oldest
  entries are dropped and the panel shows one "N events skipped" row. A
  slow client never slows down the others or the capture.
- **Reconnects**: every event's id is its database id. When the connection
  drops, the browser reconnects on its own and sends the id of the last
  event it got (`Last-Event-ID`), and the server sends what it missed, with
  no gaps or duplicates (very long gaps are summarized, as above).
- **Database reset**: if the database is replaced or reset while
  dashboards are open, the stream notices the lower ids, starts again from
  the newest event and tells the browser.

### Fallback to polling

If the stream fails three times in a row (an error, a refusal, or no data
within 10 seconds, which usually means a proxy is buffering it), the panel
says so and the dashboard goes back to refreshing everything every
`web.refresh_interval` seconds, as it did before 3.5.0. It tries the stream
again every two minutes. A browser without `EventSource` support uses the
fallback straight away. A tab that stays hidden for a minute closes its
stream to free the slot and reopens it, without losing events, when you
come back.

### Login and sessions

The stream follows the same rules as the rest of the dashboard API:

- With [Dashboard Authentication](#dashboard-authentication) on, it needs
  a signed-in viewer or admin; without a session it gets `401` JSON.
  The session cookie is the only credential: no tokens in URLs.
- An open stream does not keep a session alive: heartbeats and the stream
  itself don't count as activity for `auth.idle_timeout_minutes`, only your
  other requests do.
- Every `session_recheck_seconds`, each open stream checks its session.
  When the session expires (`auth.session_lifetime_minutes`), goes idle, or
  the account is disabled or deleted, the stream sends a final `auth` frame
  and ends, and the dashboard goes to the sign-in page. Signing out ends the
  streams of that browser at once.
- With auth off it behaves like the other endpoints (the legacy Basic Auth
  still applies if configured). The desktop app needs no login.
- The stream is read-only: blocking and every other change stay on their
  existing admin endpoints.

### Settings

```yaml
live_stream:
  enabled: true
  poll_interval_ms: 1000        # how often new events are read (minimum 250)
  heartbeat_seconds: 15         # keep-alive comment on a quiet stream
  max_clients: 50               # open streams in total (one per tab)
  max_clients_per_user: 5       # per signed-in user
  max_clients_per_ip: 10        # per client address
  client_queue_size: 500        # per client, before the oldest are dropped
  max_events_per_second: 20     # per client; the rest is summarized
  batch_size: 100               # events read per poll
  replay_on_connect: 25         # recent events a new dashboard starts with
  session_recheck_seconds: 30   # how often an open stream re-checks its session
```

Values outside the safe range are clamped with a warning at startup (for
example `poll_interval_ms` below 250 becomes 250, and `replay_on_connect`
can't exceed `client_queue_size`); values of the wrong type fall back to
the defaults. `enabled: false` turns the stream off (`/api/stream` answers
`404`) and the dashboard uses polling, as before 3.5.0.

**Connection limits**: one dashboard tab holds one stream. When a limit is
reached, a new stream gets `429` with `Retry-After` and a JSON body naming
the limit, and the panel falls back to polling. The address is the one the
dashboard sees (`X-Forwarded-For` is never trusted), so behind a reverse
proxy all browsers count as the proxy's address: raise
`max_clients_per_ip` accordingly.

### How it works

One background thread per dashboard process reads new rows from the
`events` table every `poll_interval_ms` with a short read-only query (the
event id is the cursor) and hands them to every open stream, so the
database load doesn't grow with the number of viewers. It only runs while
at least one stream is open. It never changes how capture writes; if the
database is busy, it skips one poll and tries again. The web server runs
threaded (each open stream holds a thread), on every entry point. Details
are in [docs/live-stream-design.md](docs/live-stream-design.md).

### Reverse proxies

Nothing to do for a direct connection or the Docker setup in this
repository. Behind a reverse proxy, the stream must not be buffered,
compressed or cut off early. The app sends `X-Accel-Buffering: no` and
`Cache-Control: no-cache, no-transform`, and a heartbeat every
`heartbeat_seconds`. For nginx:

```nginx
location /api/stream {
    proxy_pass http://127.0.0.1:5000;
    proxy_http_version 1.1;
    proxy_set_header Host $http_host;   # the origin check compares it
    proxy_set_header Connection "";
    proxy_buffering off;
    proxy_cache off;
    gzip off;
    proxy_read_timeout 1h;              # well above heartbeat_seconds
}
```

The stream refuses (`403`) requests whose `Origin` header doesn't match the
`Host` header, so the proxy must pass the browser's `Host` on. If a proxy
buffers anyway, the panel notices that no data arrives and falls back to
polling.

### API

`GET /api/stream` returns `text/event-stream`. Each frame has an `event:`
name and one line of JSON `data:`:

| Event | `id:` | Data |
|---|---|---|
| `hello` | none | sent first: `last_id`, `replayed`, `resync`, `poll_interval_ms`, `heartbeat_seconds` |
| `event` | the event's database id | the same fields as one item of `/api/events` |
| `summary` | the highest id it covers | `suppressed`, `by_type` (counts per event type), `reason` (`rate_limit` or `backlog`) |
| `incident` | none | `change` (`opened`, `updated` or `closed`), `incident` (as in `/api/incidents`, without the analyst's note) and `summary` (open incidents per severity); not replayed when resuming |
| `dropped` | none | `dropped`: how many entries this client's queue lost |
| `auth` | none | `reason`: `expired`, `idle`, `disabled`, `deleted` or `logged_out`; the stream ends |

Lines starting with `:` are heartbeats. To resume, send `Last-Event-ID: N`
(or `?last_event_id=N`). Errors are JSON: `401` (not signed in), `403`
(cross-origin), `404` (disabled), `429` (a connection limit, with
`Retry-After`), `503` (database busy or shutting down, with `Retry-After`).

`GET /api/stream/status` (viewer or admin) returns whether the stream is
on, how many streams are open (counts only, never who or from where), the
limits, the poll interval, whether the poller is running, its last event id
and error count, and whether the database uses WAL mode.

```bash
# with auth off, from the machine the dashboard runs on:
curl -N -k https://127.0.0.1:5000/api/stream
```

### Limits

- **About one poll interval of latency** (1 second by default), because
  the stream reads the database rather than being signalled by the
  detectors. That is what lets it work across processes.
- **GeoIP or threat intel text may be missing** from a live row when the
  event was read in the instant between being written and being enriched.
  The events table and the next page load show the full text.
- **The live view is not the record.** Bursts are summarized and slow
  clients drop entries; the database and the events table keep everything.
- **Built-in server**: the dashboard runs on Flask's threaded development
  server, as before. Running it under another WSGI server needs a threaded
  or asynchronous worker; a synchronous one would be tied up by the first
  open stream.
- **Per-process**: limits and the poller are per dashboard process. Two
  dashboard processes on one database each poll it and each enforce their
  own limits.
- **Hidden tabs** reconnect when shown again, so events from while the tab
  was hidden arrive in one go (subject to the burst limit).
- **Tested** with Flask's test client and a real threaded server on
  loopback, and the panel's JavaScript with a script engine on a fake page,
  not in every browser or behind every proxy.

---

## Whitelisting

Packets from trusted source IPs can be excluded from detection entirely by
listing them under `whitelist` in `config.yaml`. Entries can be exact IPs or
CIDR ranges, IPv4 and IPv6 mixed:

```yaml
whitelist:
  - "192.168.1.1"
  - "10.0.0.0/24"
  - "2606:4700:10::/48"
```

An IPv4 entry only matches IPv4 sources and an IPv6 entry only IPv6 ones;
an IPv4-mapped source (`::ffff:192.168.1.1`) matches as the IPv4 address it
is. Invalid entries are skipped with a warning.

Any packet whose source IP matches an entry (exact match or falls inside a
CIDR range) skips every detector — nothing is logged or alerted on for it.
A debug-level log line is emitted each time a packet is skipped this way.

---

## Notifications

NetSentry can push critical alerts (SYN flood, ARP spoofing, traffic
anomalies, port scans, DNS tunneling, TLS anomalies, brute-force login
attempts, ICMP floods, ping sweeps, DHCP starvation, rogue DHCP
servers, beaconing, and data exfiltration) out to Discord,
Telegram, and/or email as they happen, in addition to logging them and
writing them to the dashboard. All
three channels are independently configurable under `notifications` in
`config.yaml` and default to disabled — see the commented examples already
in the shipped `config.yaml`. Each channel fails independently (a bad
webhook, wrong token, or unreachable SMTP server just logs a warning) and is
throttled by `notifications.cooldown` (seconds) per source IP + event type
so a sustained attack doesn't spam you once per packet. Slack and Microsoft
Teams work the same way, see
[Slack and Microsoft Teams Notifications](#slack-and-microsoft-teams-notifications),
and `python main.py --notify-test` sends a test message to every enabled
channel.

**Discord** — create a webhook from the target channel's *Settings →
Integrations → Webhooks*, copy its URL into `notifications.discord.webhook_url`,
and set `notifications.discord.enabled: true`. Alerts arrive as a formatted
embed with the event type, source IP, timestamp, and details.

**Telegram** — message [@BotFather](https://t.me/BotFather) to create a bot
and get a bot token, then message your new bot (or add it to a group) and
grab the chat ID (e.g. via the `getUpdates` API endpoint). Fill in
`notifications.telegram.bot_token` and `notifications.telegram.chat_id`, and
set `enabled: true`.

**Email** — fill in `notifications.email.smtp_host`/`smtp_port` plus
`username`/`password` for an SMTP account (for Gmail, this typically means
an [app password](https://myaccount.google.com/apppasswords) rather than
your normal login), and `from_addr`/`to_addr`, then set `enabled: true`.
Alerts are sent as plain-text email with the event type in the subject line.

```yaml
notifications:
  cooldown: 300

  discord:
    enabled: true
    webhook_url: "https://discord.com/api/webhooks/XXXX/XXXX"

  telegram:
    enabled: true
    bot_token: "123456789:AAExampleTokenFromBotFather"
    chat_id: "123456789"

  email:
    enabled: true
    smtp_host: "smtp.gmail.com"
    smtp_port: 587
    username: "alerts@example.com"
    password: "app-password-here"
    from_addr: "alerts@example.com"
    to_addr: "you@example.com"
    use_tls: true
```

Incidents can be announced on the same channels, on top of single events:
see `incidents.notifications` in [docs/incidents.md](docs/incidents.md#notifications).

---

## Slack and Microsoft Teams Notifications

Besides Discord, Telegram and email, NetSentry can post critical alerts
to **Slack** (an incoming webhook, as a Block Kit message) and **Microsoft
Teams** (a Teams Workflows webhook, as an Adaptive Card). They work like
the other channels: the same critical event types, the same
`notifications.cooldown` per source IP and event type, each channel failing
on its own. On top of that each one has its own `min_severity`. Both are
**opt-in and disabled by default**.

### Creating the webhook

**Slack**

1. Go to <https://api.slack.com/apps>, choose **Create New App -> From
   scratch**, and pick your workspace. You can also use an existing app.
2. Under **Incoming Webhooks**, switch them on, click **Add New Webhook to
   Workspace**, and pick the channel the alerts should go to.
3. Copy the webhook URL (`https://hooks.slack.com/services/...`).

**Microsoft Teams**

1. In Teams, open the channel's **...** menu -> **Workflows** and pick the
   template **Post to a channel when a webhook request is received**. Or, in
   Power Automate, create a flow with the trigger **When a Teams webhook
   request is received** and the action **Post card in a chat or channel**
   (post as the Flow bot, with the card set to the trigger's attachment
   content).
2. Choose the team and channel, then save.
3. Copy the URL the trigger shows (`https://...logic.azure.com/workflows/...`
   or `https://...powerplatform.com/...`).

NetSentry sends the **Workflows** format, a message holding an Adaptive
Card. It does **not** use the legacy Office 365 connector ("Incoming
Webhook" connector, MessageCard format), because Microsoft is retiring
those connectors. If you still have a connector URL
(`https://<tenant>.webhook.office.com/webhookb2/...`), replace it with a
workflow.

### Configuration

```yaml
notifications:
  cooldown: 300          # shared with the other channels

  slack:
    enabled: true
    webhook_url: ""      # better: NETSENTRY_SLACK_WEBHOOK_URL, see below
    min_severity: low    # low | medium | high | critical
    include_details: true
    mention: here        # here | channel | a user group ID; critical severity only
    username: "NetSentry"
    icon_emoji: ":shield:"
    dashboard_url: "https://netsentry.example.com:5000/"
    allow_custom_host: false

  teams:
    enabled: true
    webhook_url: ""      # better: NETSENTRY_TEAMS_WEBHOOK_URL
    min_severity: high
    include_details: true
    mention: "SecOps on-call"
    dashboard_url: "https://netsentry.example.com:5000/"
    allow_custom_host: false
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Turn the channel on. |
| `webhook_url` | `""` | The webhook URL. The environment variable below wins over it. |
| `min_severity` | `low` | Only critical events at or above this level are sent (see [the severity mapping](#severity-mapping)). `low` sends every critical event, like the other channels. |
| `include_details` | `true` | Include the event's details text. |
| `mention` | `""` | **Slack:** `here`, `channel`, or a user group ID (`S0123ABCD`), added to critical-severity events only (SYN floods). **Teams:** a display name, shown as "Attention: name" on critical-severity events. It's plain text, not a real @mention, so it doesn't notify anyone by itself. |
| `username`, `icon_emoji` | `NetSentry`, `:shield:` | Slack only. Webhooks of current Slack apps ignore them; legacy webhooks honor them. |
| `dashboard_url` | `""` | When set, the message gets an **Open dashboard** button (Slack) or action (Teams). Must be an `http(s)` link. |
| `allow_custom_host` | `false` | Allow a webhook host other than the product's own (see Security). |

Mentions are entirely **your** choice in `config.yaml`. They're never taken
from event data, and a test notification never mentions anyone. A
`mention` that isn't one of the allowed forms is ignored with a warning,
so a typo can't turn into a broadcast.

**Keeping the URL out of `config.yaml`.** Anyone holding a webhook URL can
post to the channel, so treat it as a password. Set it in the environment
instead, where it wins over `webhook_url`:

```bash
export NETSENTRY_SLACK_WEBHOOK_URL="https://hooks.slack.com/services/T.../B.../..."
export NETSENTRY_TEAMS_WEBHOOK_URL="https://prod-00.westus.logic.azure.com:443/workflows/..."
```

With Docker, put the same two lines in a `.env` file next to
`docker-compose.yml`, which already passes them to the container. `.env`
is git- and docker-ignored.

### What the messages look like

**Slack:** a message colored by severity. The notification text reads
`:red_circle: Critical: SYN flood from 45.33.12.9` (with `@here` in front if
you set `mention: here`). Below it come a header with the event name, the
fields **Source IP**, **Severity**, **Time** (UTC), **Event**, and, when
known, **Country** (from [GeoIP](#geoip-enrichment)) and **Threat intel**
(the cached [AbuseIPDB/VirusTotal](#threat-intelligence-lookups) result).
Then the details, the **Open dashboard** button, and a footer like
"NetSentry on sensor-1". Link previews are off.

**Teams:** an Adaptive Card with the event name as its title in the
severity's color, a fact list with the same fields, the details, the same
footer, and an **Open dashboard** action.

Both stay within the platforms' limits: Slack's 50 blocks and 3000
characters per text (2000 per field, 150 in the header), and about 28 KB
for a Teams message. Long text is cut and ends in `...[truncated]`; for
Teams, the details are cut first.

| Severity | Slack color bar | Teams title color | Emoji |
|---|---|---|---|
| `low` | blue `#5B8DEF` | Accent | :large_blue_circle: |
| `medium` | yellow `#F0A93C` | Warning | :large_yellow_circle: |
| `high` | orange `#E8630A` | Attention | :large_orange_circle: |
| `critical` | red `#D93025` | Attention | :red_circle: |

### Delivery, cooldown and failures

- **Which events.** Only the critical event types listed under
  [Notifications](#notifications), and only those at or above the
  channel's `min_severity`.
- **Cooldown.** The same `notifications.cooldown` as the other channels,
  per channel, source IP and event type, so a sustained attack sends one
  message, not one per packet.
- **Never blocks capture.** Each channel has its own background thread and
  a queue of up to 100 messages (the oldest are dropped if a webhook falls
  that far behind), the same mechanism [SIEM forwarding](#siem-and-syslog-forwarding)
  uses. A slow or unreachable webhook never holds up packet processing or
  another channel. On shutdown, what's queued gets about two seconds to go
  out.
- **Timeouts and retries.** Connecting times out after 5 seconds and
  waiting for the answer after 10. HTTP 429 (rate limited) and 5xx answers
  are retried at most twice, waiting what `Retry-After` asks for (capped at
  30 seconds) or 1 and 2 seconds. Timeouts and connection errors aren't
  retried.
- **Configuration errors are logged once.** For Slack every other 4xx
  answer (`invalid_token`, `no_service`, `channel_not_found`,
  `channel_is_archived`, ...), and for Teams 400, 401, 403 and 404, mean the
  webhook is wrong, revoked or gone. NetSentry logs that once and stops
  sending to that channel until it restarts, instead of hammering the
  service. Other failures are logged as a warning at most once a minute.
  Nothing a channel does can crash the engine.

### Testing: `--notify-test`

```bash
python main.py --notify-test
docker compose exec netsentry python main.py --notify-test   # with Docker
```

This sends one message, **"NetSentry test notification, no action
needed"**, to every enabled channel (Discord, Telegram and email included),
prints the result for each, and exits without starting packet capture:

```
Sending a test notification (no action needed) to 3 channel(s):
  [OK] Discord: sent
  [OK] Slack (hooks.slack.com/...k3Xa): sent (HTTP 2xx)
  [FAILED] Teams (prod-00.westus.logic.azure.com/...voke): rejected (HTTP 4xx): HTTP 404
```

Other possible results are `not sent: invalid webhook URL: ...`,
`failed: timed out`, `failed: could not connect`, and
`failed (HTTP 5xx): HTTP 503 after 2 retries`. The exit code is 0 only if
every channel took the message. The test skips the cooldown and the
critical-event check, and never mentions anyone.

### Security

- **Untrusted text can't ping or phish.** Event fields contain text an
  attacker controls: DNS names, certificate fields, hostnames. In Slack
  messages `&`, `<` and `>` are escaped, which turns every
  `<!channel>`, `<!here>`, `<!everyone>`, `<@U123>`, `<#C123>` or
  `<https://...|label>` into plain text. Text objects are also marked
  `verbatim`, so Slack doesn't auto-link anything. In Teams cards angle
  brackets (so `<at>` mention tags and HTML), HTML entities and markdown
  link syntax are neutralized, and no `msteams.entities` mention is ever
  built. In both, `@channel`/`@here`/`@everyone` get a zero-width space,
  control characters are made visible (`\n`), every field has a length
  limit, and URLs and domain names are **defanged** (`hxxps[:]//evil[.]example`)
  so chat clients don't make them clickable.
- **Webhook URLs are checked at startup.** A URL must use `https`, have a
  host name, carry no credentials (`user:pass@`), and must not point to
  localhost, a private, link-local, carrier-grade NAT, multicast, reserved
  or cloud metadata address, including shorthand forms like `2130706433`.
  By default the host must be `hooks.slack.com` or `hooks.slack-gov.com`
  for Slack, and a `*.logic.azure.com`, `*.webhook.office.com`,
  `*.powerplatform.com` or other `*.azure.com` Workflows host for Teams.
  `allow_custom_host: true` accepts another host, for Mattermost's
  Slack-compatible webhooks or a proxy. It's logged as a warning at every
  startup, and the host name must then resolve only to public addresses.
  An invalid URL disables that channel with a clear error; the others keep
  working.
- **Requests** verify TLS certificates and never follow redirects. A
  redirect counts as a configuration error.
- **The URL is never shown.** Logs, `--notify-test` and every error show
  only the host and the last 4 characters of the path
  (`hooks.slack.com/...k3Xa`). The query string of a Teams URL, which holds
  its signature, is never shown at all.

### What it does not do

- **No delivery confirmation.** A 2xx answer means Slack or Teams accepted
  the message, not that anyone saw it. Webhooks can't confirm delivery to a
  specific user, and a Teams `mention` is only text.
- **Links only.** The **Open dashboard** button just opens the dashboard.
  There are no interactive buttons that act on an event (block an IP,
  acknowledge an alert) from the chat.
- **Platform limits apply.** Slack allows about one message per second per
  webhook, and Teams Workflows have their own throttling and size limits.
  Bursts beyond what the retries absorb are logged and dropped, and the
  cooldown keeps bursts rare.
- **In-memory queue.** Messages still queued when NetSentry crashes or is
  killed are lost.
- **Custom hosts are checked once.** For `allow_custom_host`, the host
  name's addresses are checked at startup, not again before each request.
- **No config reload.** NetSentry has none, so a channel stopped by a
  configuration error comes back after a restart.

---

## PCAP Export

NetSentry can automatically save the raw traffic around a critical event
(SYN flood, ARP spoofing, traffic anomalies, port scans, DNS tunneling, TLS
anomalies, brute-force login attempts, ICMP floods, ping sweeps, DHCP starvation, rogue DHCP servers, beaconing, data exfiltration) to a `.pcap` file, so you have the actual packets to dig into
later instead of just the one-line alert. It's configured under `pcap_export` in `config.yaml` and
disabled by default — see the commented example already in the shipped
`config.yaml`.

While enabled, `PcapExporter` keeps a small rolling buffer of the raw
packets it's seen, covering the last `capture_window_seconds` seconds. When
a critical event fires, that buffer (context from just before the event,
plus the triggering packet) gets written out to a `.pcap` file under
`output_dir`, which is created automatically if it doesn't exist yet. If a
single export would exceed `max_file_size_mb`, it's split across multiple
numbered files instead of one giant one. Like notifications, exports are
throttled by `notifications.cooldown` per source IP + event type, so a
sustained attack produces one `.pcap` per cooldown window rather than
hundreds of them — and a full disk or a bad `output_dir` just logs a
warning and gets skipped, it never takes down packet capture.

Files are named `{event_type}_{source_ip}_{timestamp}.pcap` (e.g.
`SYN_FLOOD_198.51.100.7_20260831T120000.pcap`), with anything unsafe for a
filename sanitized out.

```yaml
pcap_export:
  enabled: true
  output_dir: "captures/"
  max_file_size_mb: 50
  capture_window_seconds: 10
```

To inspect an exported capture, open it with [Wireshark](https://www.wireshark.org/)
(`File → Open`, or just double-click the file if Wireshark's registered as
the default `.pcap` handler), or from the command line with `tcpdump -r` /
`tshark -r`.

---

## Automatic Blocking

> **⚠️ Warning:** this feature applies real firewall rules that can block
> legitimate traffic if it's misconfigured — a false positive on a busy or
> shared network could cut off a real user, or even yourself. `dry_run`
> defaults to `true` for exactly this reason: it's the safety net that keeps
> a fresh install from ever touching your firewall by accident. Only flip it
> to `false` once you've watched `dry_run` output for a while and are
> confident the thresholds you're using aren't going to catch anything you
> care about.

NetSentry can automatically block the source IP behind a critical event
(SYN flood, ARP spoofing, traffic anomalies, port scans, DNS tunneling, TLS
anomalies, brute-force login attempts, ICMP floods, ping sweeps, DHCP starvation, rogue DHCP servers, beaconing, or data exfiltration, same as notifications/PCAP export) at the OS firewall level,
via `AutoBlocker` in `src/auto_block.py`. It's configured under `auto_block` in `config.yaml` and
disabled by default — see the commented example already in the shipped
`config.yaml`.

**How it decides what to block:**

1. `auto_block.enabled` must be `true`.
2. The event's type must meet or exceed `auto_block.min_severity`
   (`low` / `medium` / `high` / `critical` — port scans, brute-force
   login attempts, ICMP floods, and ping sweeps are `low`, traffic
   anomalies `medium`, ARP spoofing, DNS tunneling, TLS anomalies, DHCP
   starvation, rogue DHCP servers, beaconing, and data exfiltration
   `high`, SYN floods `critical`).
3. The source IP must **not** be on the `whitelist` — this is a hard rule,
   checked independently of any config, never overridden.
4. The source IP must **not** be a private/local address (loopback,
   RFC1918, link-local) — also a hard rule, in case an event is ever
   somehow attributed to one.
5. The IP must not already have an active block.

If all of that passes, `AutoBlocker` runs an OS-appropriate command via
`subprocess`, logged in full at INFO level before it runs:

- **Windows** — `netsh advfirewall firewall add rule name=NetSentry_Block_<ip> dir=in action=block remoteip=<ip>`.
  Requires an Administrator terminal; `netsh` fails silently otherwise (and
  the failure is caught and logged as a warning, not raised).
- **Linux** — `iptables -A INPUT -s <ip> -j DROP`. Requires root and
  `iptables` to be installed; same story if either is missing.
- Any other OS just logs a warning and skips blocking — it never crashes
  the engine.

Every applied block is written to the `blocked_ips` table (source IP,
`blocked_at`, `expires_at`, the event type that triggered it, and the
firewall rule's identifier) so blocks survive a restart. If
`block_duration_minutes` is nonzero, the block is automatically lifted once
it expires — `AutoBlocker` checks for expired blocks about once a minute
(piggybacking on the same per-packet callback the engine already uses, no
extra thread involved) and removes both the firewall rule and the database
row. Set `block_duration_minutes: 0` for a permanent block that only comes
off manually.

**`dry_run` (default `true`)** — when true, nothing above actually touches
the firewall: `AutoBlocker` logs exactly what command it *would* have run
and stops there, no `netsh`/`iptables` call, no database row. Use it to
watch what auto-blocking would do against your real traffic before trusting
it to act. You can also override `dry_run` at launch without editing
`config.yaml`, which is the explicit, visible way to confirm you actually
want live blocking for this run:

```bash
python main.py -i eth0 --auto-block-live   # force live mode for this run
python main.py -i eth0 --auto-block-dry-run   # force dry-run, even if config.yaml has it off
```

```yaml
auto_block:
  enabled: true
  block_duration_minutes: 60   # 0 = permanent, until manually unblocked
  min_severity: high             # low | medium | high | critical
  dry_run: false   # only after you've verified dry-run output looks right
```

The dashboard's **Blocked IPs** table (below the events table) shows every
currently-blocked IP, the event type that triggered it, and when it was
blocked/expires, sourced from `/api/blocked_ips`. Its **Manage blocked IPs**
link opens the full management page, where an admin can also unblock an
automatic block early or change how long it lasts, and where lifted blocks
are kept in a history (see [Managing Blocked IPs](#managing-blocked-ips)).
On Linux, IPv6 addresses are blocked with `ip6tables` (`iptables` only
handles IPv4).

**If something goes wrong** — a block you didn't want, or you just want to
clear everything out:

1. Check what's currently tracked: open the Blocked IPs page (or
   `python main.py --list-blocks`), or query the database directly —
   `sqlite3 netsentry.db "SELECT * FROM blocked_ips;"`.
2. Remove the firewall rule manually:
   - **Windows:** `netsh advfirewall firewall delete rule name=NetSentry_Block_<ip>`
   - **Linux:** `iptables -D INPUT -s <ip> -j DROP`
3. Remove the tracking row so the dashboard/database stay in sync:
   `sqlite3 netsentry.db "DELETE FROM blocked_ips WHERE source_ip = '<ip>';"`.
4. To stop auto-blocking entirely, set `auto_block.enabled: false` (or pass
   `--auto-block-dry-run`) and restart.

---

## Managing Blocked IPs

Besides automatic blocking, NetSentry lets an admin block and unblock IPs
and CIDR ranges by hand, extend or shorten a block, and look back at every
block and every action taken. It all goes through `BlockManager` in
`src/block_management.py`, from the dashboard or the command line, and it
uses **the same firewall commands and the same `auto_block.dry_run` switch
as automatic blocking**: one shared code path, so a manual block behaves
exactly like an automatic one. It works whether or not `auto_block.enabled`
is on.

### The Blocked IPs page

Open it from the **Manage blocked IPs** link under the dashboard's Blocked
IPs table, or go to `/blocks`. It has three tabs:

- **Active**: every active block, automatic or manual. Each row shows the IP
  or range, whether it's `auto` or `manual` (and *dry run (not applied)* if
  it was only recorded), the event type that triggered it or the reason
  given, when it was blocked, when it expires (with a live countdown), and
  who created it. Admins also get **Unblock** and **Extend** buttons, and
  can select several rows to unblock them at once.
- **History**: blocks that have ended, with how they ended (`expired` or
  `unblocked`), when, and by whom. Paginated, most recent first.
- **Audit log**: every action, newest first, filterable by action and user
  (see [The audit log](#the-audit-log)).

Admins see a block form above the tabs: an IP address or CIDR range, a
duration (15 minutes, 1 hour, 24 hours, 7 days, a custom number of minutes,
or permanent if allowed) and an optional reason. The form gives hints, but
the server checks everything again: the browser is never trusted.

A banner at the top always says which mode is active:

- **Dry run** (`auto_block.dry_run: true`, the default): blocks are recorded
  and listed as *dry run (not applied)*, but nothing touches the firewall.
  The log shows the exact command that would have run.
- **Live mode: changes affect the host firewall.** Blocking and unblocking
  run real `netsh` / `iptables` commands on this machine.

### Blocking, unblocking and changing durations

- **Block**: a single IP (the default) or a CIDR range of at most /16
  (IPv4) or /48 (IPv6). The duration is in minutes; `0` means permanent and
  is only allowed with `allow_permanent: true`, and other durations may be
  at most `max_duration_minutes`. Blocking something that's already blocked
  updates the existing entry (its expiry and reason) instead of adding a
  second firewall rule. Taking over an automatic block this way turns it
  into a manual one. A dry-run entry blocked again in live mode gets its
  rule applied then. At most `max_manual_blocks` manual blocks can be
  active at once, so the firewall's rule table can't be flooded.
- **Unblock**: works on any entry, automatic or manual, after a
  confirmation step. The firewall rule is removed through the rule
  identifier stored with the block (`NetSentry_Block_<ip>` on Windows; on
  Linux the matching `iptables -D` / `ip6tables -D`). If the firewall
  command fails, the entry stays listed, the error is shown, and a warning
  is logged: a record is never dropped while its rule may still be in
  place. In dry run, the entry is removed from the list but the firewall is
  not touched, exactly like the automatic expiry check in dry run.
- **Change duration (Extend)**: sets how long an active block (automatic or
  manual) lasts, **counted from now, not from when the block started**:
  60 minutes means "lift it an hour from now", however long it has already
  been in place. That works for extending and shortening alike; `0` makes
  it permanent (if allowed). Only NetSentry's own expiry changes; the
  firewall rule stays until the expiry check lifts it.

Expired blocks, automatic and manual, are lifted by the existing expiry
check, which the capture engine runs about once a minute, and they move to
the history. While NetSentry runs without capture (`--web-only`, or the
desktop app), expired blocks stay in place until capture runs again; the
page shows them as expired. Everything survives a restart: manual blocks
live in the same `blocked_ips` table as automatic ones, marked by `source`
(`auto` or `manual`) together with `created_by` and `reason`. Databases from
older versions get these columns added automatically on first start.

### What can never be blocked

These rules are hard-coded, not configurable. A refused attempt names the
rule that applied, and is recorded in the audit log.

| Rule | Never blocked | Why |
|---|---|---|
| `loopback` | `127.0.0.0/8`, `::1` | This machine talking to itself |
| `private` | RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), shared address space (`100.64/10`), IPv6 unique local (`fc00::/7`) | Your own network: blocking it cuts off your own devices |
| `link-local` | `169.254.0.0/16`, `fe80::/10` | Used by the local network itself (address autoconfiguration, neighbour discovery) |
| `multicast` | `224.0.0.0/4`, `ff00::/8` | Not a single host; local discovery protocols depend on it |
| `unspecified` / `broadcast` | `0.0.0.0/8`, `::`, `255.255.255.255` | Not real sources |
| `ipv4_mapped` | `::ffff:0:0/96` | Block the IPv4 address itself instead |
| `non_public` | Any other reserved or documentation range | Not a routable internet address |
| `whitelist` | Anything on the global `whitelist` | You said to trust it |
| `own_address` | This machine's own interface addresses | You'd cut off the machine NetSentry runs on |
| `gateway` | The default gateway, when it can be determined | You'd cut off the whole network's way out |
| `requester` | The address of whoever is making the request | An admin must not lock themselves out of the dashboard |

A CIDR range is refused if it **contains or overlaps** anything above, so a
range can't sneak a protected address in. Every input is validated strictly
with Python's `ipaddress` module before anything else happens: anything
that isn't exactly one valid address or range is rejected, and firewall
commands are built only from the normalized address (`ipaddress`'s own
output) and run as an argument list (never through a shell), so input like
`1.2.3.4; reboot` can never reach a command line. The reason is limited to
200 characters of plain text, with control characters removed. It is never
part of a command, and it's always displayed escaped.

### Who can change blocks

- **With dashboard authentication on** (`auth.enabled: true`): everyone
  signed in can see the active blocks, the history and the audit log;
  blocking, unblocking and changing durations need the **admin** role (a
  viewer gets `403`). Every change is a CSRF-protected request.
- **With authentication off**, the dashboard has no accounts, so it can't
  tell an admin from anyone else. **NetSentry therefore refuses anonymous
  firewall changes from the network**: the page stays read-only and every
  write is refused, unless the dashboard only listens on localhost
  (`web.host: 127.0.0.1`) *and* the request really comes from this machine.
  That's the desktop app's case, which always listens on `127.0.0.1` and
  can manage blocks without a login (recorded as `local`). Even then, each
  change must carry a token only the dashboard's own page knows, so a
  malicious website open in the same browser can't trigger one. To manage
  blocks from another machine, turn on `auth.enabled` and sign in as an
  admin.

### The audit log

Every block, unblock and duration change, and **every refused attempt**
(with the rule that refused it), is recorded with the time, who did it (a
username, `local` for the desktop app or auth-less localhost dashboard,
`cli` for the command line), the action, the target, the details, and the
result: `success`, `dry_run`, `refused` or `failed`. Entries are
append-only: nothing in the dashboard or API can change or delete one.
Audit entries and block history older than `audit_keep_days` are pruned
when NetSentry starts.

### From the command line

The same rules and audit log apply on the command line. These commands
never start packet capture:

```bash
python main.py --block 45.33.12.7 --duration 60 --reason "SSH brute force"
python main.py --block 45.33.12.0/24 --duration 0      # permanent
python main.py --unblock 45.33.12.7
python main.py --list-blocks
python main.py --audit-log --limit 20
```

`--duration` defaults to `default_duration_minutes`. They follow
`auto_block.dry_run`, and `--auto-block-live` / `--auto-block-dry-run`
override it for one command. **With dry run off, the CLI needs the same
privileges as the firewall commands**: root on Linux, an Administrator
terminal on Windows. In Docker, run them with
`docker compose exec netsentry python main.py --block ...`. Remember the
container uses host networking, so live blocks change the **host's**
firewall.

### Settings

Under `block_management` in `config.yaml`:

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | The Blocked IPs page and its endpoints. When off, the dashboard keeps its read-only Blocked IPs table. |
| `default_duration_minutes` | `60` | Duration of a manual block when none is given (`0` = permanent). |
| `max_duration_minutes` | `10080` | Longest non-permanent manual block (7 days). |
| `allow_permanent` | `true` | Allow manual blocks that never expire. |
| `max_manual_blocks` | `500` | Most active manual blocks at once. |
| `audit_keep_days` | `365` | Audit log and block history entries older than this are deleted at startup (`0` keeps everything). |

### Clearing a stuck block

If a firewall command failed (no privileges, the tool is missing, the rule
was already removed by hand...), the block stays listed so nothing is lost
silently. To clean it up by hand:

1. Look up the entry: `python main.py --list-blocks`, or
   `sqlite3 netsentry.db "SELECT id, source_ip, rule_identifier, source FROM blocked_ips;"`.
2. Remove the firewall rule with the platform's tool, using the stored rule
   identifier:
   - **Windows** (Administrator): `netsh advfirewall firewall delete rule name=NetSentry_Block_<ip>`
   - **Linux** (root): `iptables -D INPUT -s <ip> -j DROP` (`ip6tables` for IPv6)
3. Then unblock it again from the page or with `--unblock` (with the rule
   already gone, set `--auto-block-dry-run` so the entry is just removed),
   or delete the row:
   `sqlite3 netsentry.db "DELETE FROM blocked_ips WHERE id = <id>;"`.

---

## Incident Correlation

Detectors raise single events; NetSentry groups the ones that belong
together into **incidents**. A port scan, the brute force run after it
and later beaconing from the same address become one entry on the
dashboard's **Incidents** page, with a timeline by stage and a score from
0 to 100. It is on by default, works on the events database only, and
never blocks anything.

- **Grouped by actor:** the source address, the /64 network for IPv6, the
  MAC address for DHCP, NDP and router advertisement attacks, and the
  target for floods, whose sources are usually spoofed.
- **Linked when a victim starts to act:** if a host that was brute forced
  or flooded shows later-stage activity itself, its incident points back
  to the one it was attacked in.
- **Scored openly:** the event types' severity, the number of stages, the
  volume, cached threat intel and progression each add points, and the
  page shows how many.
- **Worked on:** admins mark incidents acknowledged, resolved or false
  positive and add a note; every change is in an audit log.
- **Bounded:** at most `max_open_incidents` are open at once, so a flood
  of spoofed sources can't fill memory or the database.

```yaml
incidents:
  enabled: true
  window_seconds: 900
  idle_close_seconds: 1800
  notifications:
    enabled: false      # announce incidents on the notification channels
    min_severity: high
  siem_summary: false   # send incident summaries to the SIEM
```

```bash
python main.py --list-incidents --status open
python main.py --show-incident 12
python main.py --set-incident-status 12 resolved
python main.py --rebuild-incidents    # recompute from the stored events; stop NetSentry first
```

After upgrading, only new events are correlated until you run
`--rebuild-incidents` once.

### What it does not do

- The stages are a simplified model made for NetSentry, **not** the
  official MITRE ATT&CK matrix.
- An actor is an address: an attacker who changes addresses is several
  actors, and everyone behind one NAT address is one.
- The score is a rule of thumb for sorting, not a probability.
- It sees only what the detectors report, on this one sensor. It is not a
  SIEM or a case management tool.

**More:** [docs/incidents.md](docs/incidents.md) has every setting, the
API, the scoring table and all limits;
[docs/incidents-design.md](docs/incidents-design.md) the design.

---

## Device Discovery

NetSentry lists the devices on the network segment it monitors, with
their addresses, vendor, services and when they were last there, and
raises an event when an unknown one appears. It is **passive**: it learns
from the packets it captures anyway and never sends any. It is on by
default. Use it only on networks you own or are authorized to monitor.

- **Learning first:** for 24 hours every device on a segment is the
  baseline and approved silently. An intruder who is already there is in
  it, so look through the list once.
- **Then events:** a new device is `unknown` and raises one `NEW_DEVICE`
  event. Approve it, or mark it `ignored`.
- **MAC floods:** more than 30 new MAC addresses within a minute raise
  one `MAC_FLOODING` event, and the excess is counted, not stored.
- **Devices page:** search, filters, CSV download, and a page per device
  with its services, events, label, note and audit log. Events and
  incidents show the label or vendor of a known address.
- **Never blocks:** neither event leads to an automatic block.

```yaml
assets:
  enabled: true
  learning_hours: 24
  local_networks: []          # empty = the interface's own networks
  alert_on_new_device: true
  alert_on_randomized_mac: false
  oui_paths: [data/oui.csv]
  collect_hostnames: false    # device names often contain a person's name
```

```bash
python main.py --list-devices --state unknown
python main.py --show-device 00:11:22:33:44:55
python main.py --approve-device 00:11:22:33:44:55
python main.py --export-devices devices.csv
```

### Vendor names

No vendor data ships with NetSentry. Get the IEEE's registry with

```bash
python main.py --update-oui   # the only device command that uses the network
```

or download <https://standards-oui.ieee.org/oui/oui.csv> yourself and save
it as `data/oui.csv`. Then restart NetSentry. Without it, devices show as
"unknown vendor".

### API

| Endpoint | |
|---|---|
| `GET /api/devices`, `/api/devices/summary`, `/api/devices/<id>`, `/api/devices.csv` | viewer or admin |
| `POST /api/devices/<id>/state`, `/label`, `/note`, and `/api/devices/approve-all` | admin, with the CSRF token |

### Limits and privacy

- **Approved is a note to yourself, not authentication.** MAC addresses
  are easily cloned.
- It sees only the monitored segment (on a switched network: what a
  mirrored port shows) and never a device that sends nothing.
- Phones with randomized MAC addresses look like several devices; they
  raise no event by default.
- OS hints are guesses, and used for nothing but display.
- The inventory can't be rebuilt from the stored events.
- It shows who was there and when. Host names are collected only if you
  turn it on, and nothing leaves the machine except in events.

**More:** [docs/assets.md](docs/assets.md) has every setting, the API and
all limits; [docs/assets-design.md](docs/assets-design.md) the design.

---

## Threat Intelligence Lookups

NetSentry can look up the source IP behind a critical event on
[AbuseIPDB](https://www.abuseipdb.com/) and/or
[VirusTotal](https://www.virustotal.com/) and append what they know to the
event's details, e.g.:

```
... [AbuseIPDB: 87% confidence, 42 reports | VirusTotal: 12/94 engines flagged malicious]
```

For events where the interesting address is the *destination* rather than
the source, the destination is looked up too. Today that's
[data exfiltration](#data-exfiltration-detection) and
[beaconing](#beaconing-c2-detection): the source is usually your own
internal host (private, so never looked up), and the external IP the data
went to, or the likely C2 server, is the one worth checking. Destination results are appended
separately, under the same rules (public addresses only, never whitelisted
ones, same cache and cooldown):

```
... [destination 198.51.100.7: AbuseIPDB: 87% confidence, 42 reports]
```

That enriched text shows up everywhere event details already do — the log,
Discord/Telegram/email notifications, and the dashboard, which also gets a
dedicated **Threat Intel** column. Lookups are handled by
`ThreatIntelLookup` in `src/threat_intel.py`.

This is **opt-in and disabled by default**, since both services need an API
key you have to supply yourself. Both keys are free:

- **AbuseIPDB:** create a free account, then generate a key under
  *Account → API* at <https://www.abuseipdb.com/account/api>.
- **VirusTotal:** create a free community account; your key is shown under
  your profile's *API Key* page at <https://www.virustotal.com/gui/my-apikey>.

Either service can be used on its own — if you only have one key, just leave
the other one disabled.

```yaml
threat_intel:
  enabled: true
  min_severity: high     # low | medium | high | critical
  cache_ttl_hours: 24
  abuseipdb:
    enabled: true
    api_key: "your-abuseipdb-api-key"
    max_age_days: 90     # how far back AbuseIPDB checks for reports
  virustotal:
    enabled: true
    api_key: "your-virustotal-api-key"
```

**Conserving quota.** Free tiers are tight (AbuseIPDB allows around 1,000
checks a day, VirusTotal around 500 lookups a day at 4 per minute), so
NetSentry keeps the number of lookups low:

- Only events at or above `min_severity` are looked up. This uses the same
  severity ranking as `auto_block.min_severity`.
- Every result is cached per IP, in memory and in the `threat_intel_cache`
  table in the SQLite database so the cache survives restarts. The IP is
  only queried again once the cached result is older than
  `cache_ttl_hours`. Clean results are cached too.
- A sustained attack from one IP never queries the APIs more than once per
  `notifications.cooldown` window, even while a service is failing.
- Private/local/reserved addresses (loopback, RFC1918, link-local) and
  whitelisted IPs are never looked up.

**Failures.** Each service is queried independently with a 5-second
timeout. A bad API key, a rate limit (HTTP 429), a timeout or a network
error is logged as a single warning. It never stops the other service from
being queried and never interrupts packet capture; the event just goes out
without that service's results.

---

## GeoIP Enrichment

NetSentry can add where the public IPs behind an event are located, and who
operates their network, to the event's details:

```
... [GeoIP: Frankfurt am Main, Germany (DE), AS24940 Hetzner Online GmbH]
```

For events that name a destination ([beaconing](#beaconing-c2-detection)
and [data exfiltration](#data-exfiltration-detection)), the destination is
looked up too. That's usually the more interesting end, since the source
is your own internal host:

```
... [GeoIP destination 198.51.100.7: Ashburn, United States (US), AS14618 Amazon.com, Inc.]
```

Like threat intel, the enriched text shows up everywhere event details do:
the log, notifications, and the dashboard. Lookups are handled by
`GeoIPLookup` in `src/geoip.py`, and run right after an event is saved,
before threat intelligence and notifications.

Lookups run **entirely offline** against a database file on disk, so there
are no API keys, no quotas and no network calls, and every event is
enriched, not just critical ones. Private/local/reserved addresses are
never looked up (they aren't in any GeoIP database anyway).

**Getting a database.** This is **opt-in and disabled by default**, because
NetSentry doesn't ship a database. You need a MaxMind-format `.mmdb` file,
and two free options work out of the box:

- **MaxMind GeoLite2** (<https://dev.maxmind.com/geoip/geolite2-free-geolocation-data>):
  create a free account, then download **GeoLite2 City** (or Country) and,
  optionally, **GeoLite2 ASN**. MaxMind's EULA applies.
- **DB-IP Lite** (<https://db-ip.com/db/lite.php>): no account needed.
  Download **IP to City Lite** (or Country Lite) and, optionally, **IP to
  ASN Lite** in MMDB format. Licensed CC BY 4.0, so if you show its data
  publicly, credit DB-IP.

Put the files in `data/` (the Docker setup mounts that folder) and point
`config.yaml` at them. Both providers update their databases monthly;
replace the file and restart NetSentry to pick up a new one. `.mmdb` files
are git-ignored, so they're never committed by accident.

```yaml
geoip:
  enabled: true
  database_path: "data/GeoLite2-City.mmdb"     # city or country database
  asn_database_path: "data/GeoLite2-ASN.mmdb"  # optional; leave empty to skip
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Turn GeoIP enrichment on/off. |
| `database_path` | `data/GeoLite2-City.mmdb` | City or country database (GeoLite2 City/Country, DB-IP City/Country Lite). A country database gives the country only. |
| `asn_database_path` | `""` | Optional ASN database (GeoLite2 ASN, DB-IP ASN Lite) for the network owner, e.g. `AS15169 Google LLC`. |

**Failures.** A missing or unreadable database file, or the `maxminddb`
package not being installed, is logged as a warning once at startup, and
GeoIP enrichment then does nothing for that run. It never stops packet
capture. An address the database doesn't know just gets no GeoIP text.

**Accuracy.** Free GeoIP databases are usually right about the country, but
the city is often only approximate, and for cloud, VPN, and anycast
addresses the location is where the provider registered the range, not
where the machine is. Treat it as context, not proof.

---

## Reports

NetSentry can sum up what it detected over a period as a PDF report, to
read later, file away, or send to someone who doesn't want to dig through
the dashboard. Reports are generated with [reportlab](https://www.reportlab.com/)
(pure Python, charts included, no system libraries), straight from the
events database.

**What a report contains**

- **Title** with the time range covered, and when the report was generated.
- **Summary:** total events, critical events (the types NetSentry sends
  notifications for), and distinct source IPs, each compared with the
  previous period of the same length.
- **Events by type:** a bar chart and a table with each type's share.
- **Event timeline:** event volume across the period, in 5-minute, hourly,
  6-hourly or daily buckets depending on its length.
- **Top source IPs:** event counts and each IP's most common event type
  (`top_n_sources` rows).
- **Events by country**, when [GeoIP enrichment](#geoip-enrichment) has
  located events.
- **Threat intelligence:** IPs active in the period with notable
  [AbuseIPDB / VirusTotal](#threat-intelligence-lookups) results
  (confidence of 25% or more, or flagged malicious by at least one engine).
- **Blocked IPs:** [auto-block](#automatic-blocking)'s current blocks, and
  which of them were applied during the period. Blocks that were already
  lifted again aren't kept anywhere, so they don't appear.
- **Incidents:** the 15 highest-scoring [incidents](#incident-correlation)
  with events in the period, without those marked false positive.
- **Notable events:** critical events first, newest first, capped at
  `max_notable_events`.

Optional sections (countries, threat intel, blocked IPs) are left out when
there's nothing to show, and a period with no events still produces a valid
report that says so. Long event details are wrapped and cut off, so the
layout never breaks. Every page has a footer with the report title, the
generation time and the page number.

**On demand, from the command line.** `--report` writes a report from the
database and exits. It never starts packet capture, so it needs no
privileges, just the database:

```bash
python main.py --report daily     # yesterday (local time)
python main.py --report weekly    # the last 7 whole days
python main.py --report custom --from 2026-11-01 --to 2026-11-07
python main.py --report custom --from 2026-11-12T08:00            # until now
python main.py --report daily --report-output ~/netsentry-yesterday.pdf
```

`--from` and `--to` take an ISO date or date-time in local time. A date on
its own for `--to` includes that whole day, so the custom example above
covers seven days. Reports go to `reports.output_dir` unless
`--report-output` says otherwise, and the path of the written file is
printed. With Docker, run it inside the container:
`docker compose exec netsentry python main.py --report daily`.

**From the dashboard.** The **Download report** button next to the chart
range selector downloads a report for the selected range (1h, 24h or 7d,
ending now). It's served by `/api/report?range=1h|24h|7d|30d`, which
generates the PDF on the fly and doesn't write anything to disk.

**On a schedule.** Set `reports.enabled: true` to have NetSentry write a
daily and/or weekly report into `output_dir` on its own while it's
capturing:

```yaml
reports:
  enabled: true
  output_dir: "reports/"
  daily: true
  daily_time: "08:00"      # local time
  weekly: true
  weekly_day: "monday"
  weekly_time: "08:00"
  max_notable_events: 20
  top_n_sources: 10
  keep_reports: 30
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Turn scheduled reports on. On-demand reports work regardless. |
| `output_dir` | `reports/` | Where scheduled (and, by default, CLI) reports are written. |
| `daily` / `daily_time` | `true` / `"08:00"` | Each day at this local time, write a report on the previous day: `report_daily_2026-11-11.pdf`. |
| `weekly` / `weekly_day` / `weekly_time` | `true` / `"monday"` / `"08:00"` | Each week on this day and local time, write a report on the 7 days before it: `report_weekly_2026-11-02.pdf`. |
| `max_notable_events` | `20` | Rows in the notable events table. |
| `top_n_sources` | `10` | Rows in the top source IPs table. |
| `keep_reports` | `30` | Keep this many scheduled reports and delete the oldest beyond that. `0` keeps them all. On-demand reports in the same folder are never deleted. |

How the schedule works:

- The schedule is checked about once a minute, piggybacking on packet
  processing the same way auto-block's expiry check does, so there's no
  extra thread. Scheduled reports are only written while NetSentry is
  capturing (not with `--web-only`). On a very quiet network a report can
  come a little later than its time, as soon as the next packet arrives.
- Each report's filename comes from the period it covers, and a report
  that already exists is never generated again, so restarting NetSentry
  doesn't create duplicates. If NetSentry was down when a report was due,
  the most recent missed daily and weekly reports are written once it's
  back (older ones aren't backfilled; use `--report custom` for those).
- If a report fails to generate (say, a full disk), a warning is logged and
  it's tried again 15 minutes later. It never interrupts capture.
- An invalid `daily_time`, `weekly_time` or `weekly_day` disables that
  schedule with a warning at startup.

The report folder is created automatically. In Docker it's the
bind-mounted `./reports/` folder next to `docker-compose.yml` (see
[Volume layout](#volume-layout)), and generated reports are git-ignored.

---

## SIEM and Syslog Forwarding

NetSentry can forward every event it detects to a SIEM or log platform,
such as Splunk, Elastic (ELK), Wazuh, Graylog, or any standard syslog
collector (rsyslog, syslog-ng, ...), so its alerts sit next to the rest of
your security data. Each event goes out as soon as it's saved to the
database and enriched with GeoIP and threat intel, in one of three formats,
over UDP, TCP, TLS, or into a local file a log shipper tails.

This is **opt-in and disabled by default**. Forwarding never slows down or
breaks packet capture. The engine only puts the event on an in-memory
queue and moves on, and each destination has its own background sender,
so a collector that's down or slow doesn't affect other destinations,
notifications, PCAP export, or the dashboard.

```yaml
siem:
  enabled: true
  destinations:
    - name: syslog
      format: rfc5424        # rfc5424 | cef | json
      transport: udp         # udp | tcp | tls | file
      host: "192.168.1.20"
      port: 514
```

Then check that every destination is reachable before you start capturing:

```bash
python main.py --siem-test
```

### Formats

| Format | What it is | Use it for |
|---|---|---|
| `rfc5424` | Standard syslog ([RFC 5424](https://www.rfc-editor.org/rfc/rfc5424)) with the event's fields in a structured data element | Any syslog collector: rsyslog, syslog-ng, Graylog's Syslog inputs, Wazuh's remote syslog, Splunk syslog inputs |
| `cef` | ArcSight Common Event Format | SIEMs with CEF parsers: ArcSight, QRadar, Splunk (with a CEF add-on), Microsoft Sentinel via a CEF/syslog agent, Elastic's CEF integration |
| `json` | One JSON object per line (NDJSON), with a versioned schema; optionally with [Elastic Common Schema](https://www.elastic.co/guide/en/ecs/current/index.html) field names | Elastic (Filebeat, Logstash, Elastic Agent), Splunk's `_json`, Graylog's JSON extractor, Wazuh's JSON decoder, your own scripts |

An RFC 5424 message looks like this (one line):

```
<133>1 2026-11-26T09:15:02.123Z sensor-1 netsentry 4242 BRUTE_FORCE [netsentry@32473 schema_version="1" timestamp="2026-11-26T09:15:02.123Z" event_type="BRUTE_FORCE" event_name="Brute force" event_id="57" severity="low" severity_score="25" sensor="sensor-1" source_ip="45.33.12.9" source_port="40112" source_mac="aa:bb:cc:dd:ee:01" destination_ip="10.0.0.5" destination_port="22" protocol="TCP" source_country="Germany" source_country_code="DE"] Brute force from 45.33.12.9: SSH: 14 connection attempts to 10.0.0.5:22 in 60s (threshold: 10)
```

The same event in CEF:

```
CEF:0|NetSentry|NetSentry|3.1.0|BRUTE_FORCE|Brute force|3|rt=1795684502123 dvchost=sensor-1 externalId=57 src=45.33.12.9 spt=40112 dst=10.0.0.5 dpt=22 smac=aa:bb:cc:dd:ee:01 proto=TCP cs1Label=severity cs1=low cs2Label=sourceCountry cs2=Germany flexNumber1Label=schemaVersion flexNumber1=1 msg=SSH: 14 connection attempts to 10.0.0.5:22 in 60s (threshold: 10)
```

And in JSON:

```json
{"schema_version":1,"timestamp":"2026-11-26T09:15:02.123Z","event_type":"BRUTE_FORCE","event_name":"Brute force","event_id":57,"severity":"low","severity_score":25,"sensor":"sensor-1","source_ip":"45.33.12.9","source_port":40112,"source_mac":"aa:bb:cc:dd:ee:01","destination_ip":"10.0.0.5","destination_port":22,"protocol":"TCP","details":"SSH: 14 connection attempts to 10.0.0.5:22 in 60s (threshold: 10)","source_country":"Germany","source_country_code":"DE","netsentry_version":"3.1.0"}
```

`32473` in the RFC 5424 structured data ID is the private enterprise
number RFC 5424 reserves for examples and documentation; NetSentry doesn't
have one of its own.

### Transports

| Transport | Delivery | Notes |
|---|---|---|
| `udp` | One datagram per event, fire and forget | The classic syslog transport ([RFC 5426](https://www.rfc-editor.org/rfc/rfc5426)). Lossy: nothing confirms an event arrived. Default port 514. |
| `tcp` | A persistent connection | Default port 514. Framing is RFC 6587 octet counting (`<length> <message>`) for `rfc5424` and `cef`, and one object per line for `json`; set `framing: newline` or `framing: octet_counting` to override. |
| `tls` | TCP inside TLS 1.2 or newer ([RFC 5425](https://www.rfc-editor.org/rfc/rfc5425)) | The collector's certificate and hostname are verified. Default port 6514. Same framing as `tcp`. |
| `file` | Appended to a local file, one event per line | Rotated at `max_size_mb`, keeping `backup_count` old files. For Wazuh, Filebeat, the Splunk Universal Forwarder, or any agent that tails a file. |

Not every TCP input speaks octet counting: rsyslog, syslog-ng, Graylog's
Syslog TCP input and Filebeat's `syslog` input do, but **Splunk's raw TCP
inputs and Logstash's `json_lines` codec expect one event per line**, so
use `framing: newline` for those.

One event is at most **8192 bytes** over UDP, TCP and TLS (64 KB in a
file). A bigger one has its details text cut first and is marked
`truncated` (`"truncated":true` in JSON, `truncated="true"` in RFC 5424,
`cs6=truncated` in CEF).

### Settings

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Turn forwarding on/off. |
| `destinations` | `[]` | Where events go, see below. |
| `hostname` | `""` | Sent as the syslog HOSTNAME and the sensor name in every format. Empty means this machine's hostname. |
| `app_name` | `netsentry` | The syslog APP-NAME. |
| `facility` | `local0` | The syslog facility: `kern`, `user`, `mail`, `daemon`, `auth`, `syslog`, `lpr`, `news`, `uucp`, `cron`, `authpriv`, `ftp`, `ntp`, `security`, `console`, `solaris-cron`, or `local0` to `local7`. |
| `queue_size` | `10000` | Events held in memory per destination while it can't keep up. |
| `include_details` | `true` | Include the human-readable details text. |
| `ecs_fields` | `false` | Use Elastic Common Schema field names for every `json` destination. |

Each destination takes:

| Key | Default | Meaning |
|---|---|---|
| `name` | *(required)* | A unique name, shown in the log and on the dashboard. |
| `format` | *(required)* | `rfc5424`, `cef` or `json`. |
| `transport` | *(required)* | `udp`, `tcp`, `tls` or `file`. |
| `host` | *(required for network transports)* | The collector's hostname or IP address. |
| `port` | `514` (`udp`/`tcp`), `6514` (`tls`) | The collector's port. |
| `min_severity` | `low` | Only events at or above this level are sent: `low`, `medium`, `high` or `critical`. See the mapping below. |
| `framing` | `auto` | `tcp`/`tls` only: `auto`, `octet_counting` or `newline`. |
| `ca_file` | `""` | `tls` only: a CA bundle to verify the collector against. Empty uses the system's trusted CAs. |
| `client_cert`, `client_key` | `""` | `tls` only: a client certificate and its key, for mutual TLS. The key can be in the certificate file. |
| `verify` | `true` | `tls` only: verify the collector's certificate and hostname. See below before turning this off. |
| `path` | *(required for `file`)* | The file to write. Its folder is created if it's missing. |
| `max_size_mb` | `50` | `file` only: rotate the file at this size. |
| `backup_count` | `5` | `file` only: rotated files to keep. `0` keeps none: the file starts over instead. |

Every destination is checked at startup. One with an unknown format or
transport, a port outside 1 to 65535, a missing required setting, or a
misspelled key is logged as an error and **skipped**; the others still
work. A TLS destination whose CA, certificate or key file can't be loaded
is shown as disabled.

### Severity mapping

NetSentry's own levels are the ones `auto_block` and `threat_intel` already
use for their `min_severity`. Each format maps them onto its own scale:

| NetSentry | Event types | Syslog severity | CEF severity | `severity_score` / ECS `event.severity` |
|---|---|---|---|---|
| `low` | `PORT_SCAN`, `BRUTE_FORCE`, `ICMP_FLOOD`, `PING_SWEEP`, `ICMP_OVERSIZED`, and any type not listed here | 5 (notice) | 3 | 25 |
| `medium` | `TRAFFIC_ANOMALY`, `ML_ANOMALY` | 4 (warning) | 5 | 50 |
| `high` | `ARP_SPOOF`, `DHCP_STARVATION`, `ROGUE_DHCP_SERVER`, `DNS_TUNNEL`, `TLS_ANOMALY`, `BEACONING`, `DATA_EXFILTRATION` | 3 (error) | 8 | 75 |
| `critical` | `SYN_FLOOD` | 2 (critical) | 10 | 100 |

The syslog PRI is `facility * 8 + severity`, so a `SYN_FLOOD` on `local0`
is `<130>`.

### Queue, drops and reconnects

- Each destination has its own queue of up to `queue_size` events. When
  it's full, the **oldest** queued event is dropped to make room: during an
  outage, the most recent events are usually the ones you want. Drops are
  counted (on the dashboard) and logged at most once a minute, never once
  per event.
- A destination that can't be reached is retried **forever**, with
  exponential backoff: 1s, 2s, 4s, and so on, up to 60s between attempts.
  Events wait in the queue meanwhile, in order. The log only records state
  changes (connected, connection lost, connection restored), not every
  retry.
- A TCP or TLS connection the collector closed (say, because it
  restarted) is noticed before the next send and reopened, instead of the
  event being written into a dead connection.
- An event that fails to send five times on a working connection is given
  up on and counted as failed, so one bad event can't block the queue.
- Every network step has a timeout, hostname resolution included (5s
  each), so a collector that hangs can't block its sender for long.
- On shutdown, NetSentry spends up to about two seconds sending what's
  still queued, then stops. Anything still queued is counted as dropped
  and logged.
- Full event payloads are never logged above DEBUG, and nothing secret
  (API keys, passwords) is ever part of an event.

### TLS

With `transport: tls`, NetSentry requires **TLS 1.2 or newer** and
verifies the collector's certificate and that it matches `host`, against
`ca_file` or the system's trusted CAs. Set `client_cert` and `client_key`
for collectors that require mutual TLS.

```yaml
    - name: elastic
      format: json
      transport: tls
      host: "logstash.example.com"   # must be a name on the collector's certificate
      port: 6514
      ca_file: "certs/siem-ca.pem"
      client_cert: "certs/netsentry-client.pem"
      client_key: "certs/netsentry-client-key.pem"
```

`verify: false` turns both checks off. The connection is still encrypted,
but anyone between NetSentry and the collector can impersonate it and read
every event. NetSentry logs a warning at every startup while it's off,
and `--siem-test` flags it. Only use it to try out a lab collector with a
throwaway certificate.

### Testing destinations: `--siem-test`

`python main.py --siem-test` sends **one synthetic test event** to every
configured destination, in that destination's format, prints how it went,
and exits without starting packet capture. It works before you turn
`siem.enabled` on.

```
Sending a synthetic 'siem_test' event (not a real detection) to 3 destination(s):
  [OK] syslog (rfc5424 over udp to 192.168.1.20:514): sent (UDP: delivery is not confirmed)
  [FAILED] elastic (json over tls to logstash.example.com:6514): TLS certificate verification failed: Hostname mismatch, certificate is not valid for 'logstash.example.com'.
  [OK] wazuh (json over file to netsentry-events.ndjson): sent
```

The test event's type is **`siem_test`**, its details say "NetSentry SIEM
forwarding test event -- not a real detection", and it's flagged as a test
in every format (`"test":true` in JSON, `test="true"` in RFC 5424,
`cs6=test` in CEF, the `test` tag in ECS), so a SIEM rule can ignore it.
The exit code is 0 only if every destination took the event. Over UDP,
"sent" only means it left this machine: UDP can't confirm delivery, so
check the collector.

With Docker: `docker compose exec netsentry python main.py --siem-test`.

### Dashboard status

The dashboard's **SIEM Forwarding** panel shows, for each destination, its
state (`connected`, `connecting`, `retrying`, `disabled`, or `stopped`),
the events sent and dropped, and the last error and when it happened. It's
read-only and fed by `GET /api/siem/status`, which needs a signed-in user
when [dashboard authentication](#dashboard-authentication) is on, like
every other API. It shows the collector's host and port, or only the file
name for a file destination, never credentials or file paths. With
`--web-only`, nothing is forwarding, so the panel says so.

### Platform examples

**Splunk.** Send CEF or RFC 5424 over UDP or TCP to a Splunk network
input (or to a syslog server that Splunk reads from), or JSON over TCP.
Splunk's raw TCP inputs split events on newlines, so use
`framing: newline` there. NetSentry doesn't push to the HTTP Event
Collector (HEC).

```yaml
    - name: splunk
      format: json
      transport: tcp
      host: "splunk.example.com"
      port: 5514
      framing: newline
```

```ini
# Splunk inputs.conf
[tcp://5514]
sourcetype = _json
index = netsentry
```

**Elastic.** Either let Filebeat (or Elastic Agent) read a file
destination, which survives Elastic being down for a while, or send to a
Logstash TCP/TLS input. Turn on `ecs_fields` so the events land with ECS
names.

```yaml
siem:
  enabled: true
  ecs_fields: true
  destinations:
    - name: filebeat
      format: json
      transport: file
      path: "siem/netsentry-events.ndjson"
```

```yaml
# filebeat.yml
filebeat.inputs:
  - type: filestream
    id: netsentry
    paths: ["/opt/netsentry/siem/netsentry-events.ndjson*"]
    parsers:
      - ndjson:
          target: ""
          overwrite_keys: true
```

```
# Logstash, for a tls destination with framing: newline
input { tcp { port => 6514 ssl_enabled => true ssl_certificate => "..." ssl_key => "..." codec => json_lines } }
```

**Wazuh.** Use a file destination and let the Wazuh agent read it; its
JSON decoder picks up the fields.

```yaml
    - name: wazuh
      format: json
      transport: file
      path: "siem/netsentry-events.ndjson"
```

```xml
<!-- ossec.conf on the agent -->
<localfile>
  <log_format>json</log_format>
  <location>/opt/netsentry/siem/netsentry-events.ndjson</location>
</localfile>
```

**Graylog.** Point an RFC 5424 destination at a Syslog UDP or TCP input
(TCP understands octet counting), or send JSON with `framing: newline` to a
Raw/Plaintext TCP input and parse it with a JSON extractor or pipeline
rule. NetSentry doesn't speak GELF itself.

```yaml
    - name: graylog
      format: rfc5424
      transport: tcp
      host: "graylog.example.com"
      port: 1514
```

### Field reference

**JSON** (`ecs_fields: false`). Fields that don't apply to an event are
left out, never sent as `null`.

| Field | Meaning |
|---|---|
| `schema_version` | Revision of this schema, currently `1`. Bumped when a field is renamed or changes meaning; new fields don't bump it. |
| `timestamp` | When the event was detected, RFC 3339 in UTC with milliseconds. |
| `event_type`, `event_name` | E.g. `PORT_SCAN` and "Port scan". |
| `event_id` | The event's ID in NetSentry's database. |
| `severity`, `severity_score` | NetSentry's level and its 0-100 score (see the mapping). |
| `sensor` | `siem.hostname`, or this machine's hostname. |
| `source_ip`, `source_port`, `source_mac` | Who triggered the event. Ports, MAC and protocol come from the packet that triggered it. DHCP starvation has no source IP, only a MAC. |
| `source_vendor` | Only on `NEW_DEVICE` events: the vendor of the MAC address, when the IEEE data knows it. |
| `destination_ip`, `destination_port` | The other end, when there is one. |
| `protocol`, `interface` | E.g. `TCP`, and the capture interface. |
| `details` | The human-readable details, including any GeoIP and threat intel text. |
| `source_country`, `source_country_code`, `source_city`, `source_asn`, `source_as_org` | GeoIP fields, with [GeoIP enrichment](#geoip-enrichment) on. Also `destination_*`. |
| `source_abuse_score`, `source_abuse_reports`, `source_vt_malicious`, `source_vt_engines` | AbuseIPDB and VirusTotal results, with [threat intel](#threat-intelligence-lookups) on. Also `destination_*`. |
| `incident_id`, `incident_change`, `incident_status`, `incident_actor`, `incident_score`, `incident_stages`, `incident_event_count`, `incident_first_seen` | Only on [incident](#incident-correlation) summaries (`event_type` `incident`, with `incidents.siem_summary` on). The change is `opened`, `escalated` or `closed`; the stages are comma-separated. |
| `truncated` | `true` if the event was shortened to fit the size limit. |
| `test` | `true` only on the `--siem-test` event. |
| `netsentry_version` | The NetSentry version that sent it. |

**JSON with `ecs_fields: true`** uses `@timestamp`, `message` (a one-line
summary with the details), `event.kind` (`alert`), `event.category`
(`intrusion_detection`, `network`), `event.code` (the event type),
`event.id`, `event.severity` (the score), `log.level` (NetSentry's level),
`rule.name`, `source.ip`/`port`/`mac`, `source.geo.country_name`/
`country_iso_code`/`city_name`, `source.as.number`/`organization.name`, the
same under `destination.*`, `network.transport`, `observer.name`/
`hostname`/`product`/`vendor`/`version`/`type` (`ids`),
`observer.ingress.interface.name`, `ecs.version`, and `tags`. NetSentry's
own extras are under `netsentry.*`: `schema_version`, `severity`,
`threat_intel.source`/`destination`, `incident.*` (on incident
summaries), `source_vendor`, `truncated`, and `test`.

**CEF.** The header is `CEF:0|NetSentry|NetSentry|<version>|<event type>|<event name>|<severity 0-10>|`.
The extension uses:

| Key | Meaning |
|---|---|
| `rt` | Detection time, milliseconds since the epoch |
| `dvchost` | The sensor name |
| `externalId` | The event's database ID |
| `src`, `spt`, `smac` | Source IPv4 address, port, MAC |
| `dst`, `dpt` | Destination IPv4 address, port |
| `c6a2`, `c6a3` | Source / destination IPv6 address (with their labels) |
| `proto` | The protocol |
| `deviceInboundInterface` | The capture interface |
| `cs1` (`severity`) | NetSentry's level |
| `cs2` / `cs3` (`sourceCountry` / `destinationCountry`) | GeoIP country |
| `cs4` / `cs5` (`sourceNetwork` / `destinationNetwork`) | GeoIP network owner, e.g. `AS24940 Hetzner Online GmbH` |
| `cs6` (`netsentryFlags`) | `test` and/or `truncated` |
| `cn1` / `cn2` (`sourceAbuseScore` / `sourceVirusTotalMalicious`) | Threat intel for the source |
| `cn3` (`destinationAbuseScore`) | Threat intel for the destination |
| `flexNumber1` (`schemaVersion`) | The schema version |
| `flexNumber2` (`incidentId`), `flexString1` (`incidentChange`) | On incident summaries: the incident and what happened to it |
| `flexString2` (`sourceVendor`) | On `NEW_DEVICE` events: the vendor of the MAC address |
| `msg` | The details text (always last) |

**RFC 5424.** PRI from `facility` and the severity, the timestamp in UTC,
HOSTNAME from `hostname`, APP-NAME from `app_name`, PROCID is NetSentry's
process ID, and MSGID is the event type. The structured data element
`[netsentry@32473 ...]` carries the JSON fields above except `details`,
which is the message text.

**Log injection.** Events contain text attackers control: DNS query names,
TLS certificate fields, hostnames. Every value is cleaned before it's sent:
line breaks and other control characters are escaped (`\n`, `\x1b`, ...),
each field has a length limit, and invalid UTF-8 is replaced. On top of
that, `"`, `\` and `]` are escaped in RFC 5424 structured data, `|` and `\`
in CEF headers, and `=`, `\` and line breaks in CEF extensions. A crafted
DNS name can't add a syslog line, break out of the structured data, or add
CEF keys.

### What it does not do

- **No HTTP push.** There's no Splunk HEC, Elasticsearch bulk API, or
  other HTTP output. Use a network input or a file a shipper reads.
- **No delivery guarantee.** UDP is lossy by design. The queue lives in
  memory, so events still queued when NetSentry crashes or is killed are
  lost (a normal shutdown sends what it can for a couple of seconds).
  Events dropped because the queue was full are only counted. For the
  strongest guarantee, use a file destination and a shipper with its own
  persistent queue (Filebeat, Wazuh, the Splunk Universal Forwarder).
- **No acknowledgements.** Over TCP and TLS, "sent" means the operating
  system accepted the data, not that the collector processed it; syslog
  has no application-level acknowledgements.
- **No GELF, LEEF, or vendor-specific APIs.** The three formats above are
  what's supported.
- **Only new events.** Events already in the database aren't sent; there's
  no backfill.
- The `--web-only` dashboard doesn't forward anything; forwarding runs
  alongside capture.

---

## IPv6 Support

NetSentry watches IPv4 and IPv6 traffic side by side. Every detector,
enrichment, export and output handles both families, and IPv4 behaves
exactly as before. Set `ipv6.enabled: false` to go back to IPv4-only
capture (`ip or arp`); the default capture filter is `ip or ip6 or arp`.

```yaml
ipv6:
  enabled: true
  aggregate_prefix_length: 64   # 1-128; 128 turns aggregation off
  block_prefix: false           # auto-block the aggregation prefix (/48 or longer only)
  ndp_spoofing: {enabled: true, max_mac_changes: 1, window_seconds: 300, max_addresses_per_mac: 20, cooldown: 60}
  rogue_ra: {enabled: true, trusted_routers: [], learn_trusted_router: true, learning_seconds: 120,
             ra_flood_max: 30, ra_flood_window_seconds: 10, cooldown: 60}
  rogue_dhcpv6: {enabled: true, trusted_servers: [], learn_trusted_server: true, learning_seconds: 120,
                 alert_on_multiple_servers: true, server_window_seconds: 300, cooldown: 60}
```

### What the sniffer parses

The sniffer (still the only module that imports Scapy) reads the IPv6
header (hop limit, flow label), walks the extension header chain
(hop-by-hop, routing, destination options, fragment) and finds the upper
layer behind it: TCP (including TLS ClientHellos), UDP, DNS, ICMPv6,
Neighbor Discovery, Router Advertisements and DHCPv6. The walk is bounded:
a packet with more than 8 extension headers or more than 1024 bytes of
them, or a truncated header, is skipped with a debug log line instead of
being parsed. Fragments are marked as such; a non-first fragment has no
upper-layer header, so it carries no ports. `ip_length` is the IPv6 payload length plus the 40-byte header, so
traffic volumes are comparable across families. ICMPv6 echo requests (type
128) count for ping sweep and ICMP flood detection.

### Prefix aggregation

An IPv6 host can use a new address from its /64 for every connection, so
counting per address would let a scanner or flooder stay under every
threshold. Port scan, SYN flood, traffic anomaly, brute force, ICMP, DNS
query rate and ML anomaly detection therefore count public IPv6 sources
per `/aggregate_prefix_length` prefix (default /64). An event from an
aggregated source names both the prefix and the most active address, for
example `...; source prefix 2606:4700:10:20::/64 (37 addresses seen, most
active 2606:4700:10:20::9)`, and its `source_ip` is that most active
address. Link-local, unique local and other non-public IPv6 sources are
still counted per address, so busy LAN hosts are never lumped together.
IPv4 sources are always counted per address. Every per-source table is
capped (10,000 sources, least recently active dropped first) so random
source addresses cannot exhaust memory.

### Link-local attack detection

Three detectors cover IPv6's link-local control plane. Their events are
critical, ranked `high`, and go through notifications, PCAP export, GeoIP
and threat intel, the whitelist, SIEM forwarding and the dashboard like
every other event. Each has a cooldown per source and event type.

| Event type | Attack | What raises it |
|---|---|---|
| `NDP_SPOOF` | Neighbor Discovery spoofing, the IPv6 counterpart of ARP spoofing (parasite6, Scapy). | An unsolicited Neighbor Advertisement with the Override flag that rebinds a known address to another MAC; more than `max_mac_changes` MAC changes for one address in `window_seconds`; or one MAC claiming more than `max_addresses_per_mac` addresses. Duplicate Address Detection probes from `::` are ignored. |
| `ROGUE_RA` | A rogue router advertising itself (fake_router6) to become the default gateway, or announcing a router lifetime of 0 to cut hosts off. | A Router Advertisement from a router that isn't in `trusted_routers` (link-local addresses or MACs), the whitelist, or learned during the first `learning_seconds` when `trusted_routers` is empty. Lifetime 0 is called out in the details. |
| `RA_FLOOD` | A Router Advertisement flood (flood_router26) that exhausts hosts' route and address tables. | More than `ra_flood_max` advertisements on the segment within `ra_flood_window_seconds`, trusted or not. |
| `ROGUE_DHCPV6_SERVER` | A rogue DHCPv6 server handing out attacker-controlled DNS servers. | An ADVERTISE or REPLY from a server whose address and DUID aren't in `trusted_servers`, the whitelist, or learned; with nothing trusted, a second server answering within `server_window_seconds`. |

**These attacks are only visible on the local segment.** NDP, Router
Advertisements and DHCPv6 use link-local and multicast addresses that never
cross a router, so NetSentry must capture on the same link (VLAN) as the
hosts it protects. A sensor behind a router, or in Docker bridge mode, sees
none of them. As with DHCP, set `trusted_routers` and `trusted_servers`
explicitly in production: learning trusts whichever router or server is
heard first, which could already be a rogue one.

### Whitelists, private addresses and blocking

- Whitelist and detector ignore lists take IPv4 and IPv6 addresses and CIDR
  ranges mixed. An entry only ever matches its own family, an IPv4-mapped
  address (`::ffff:192.0.2.1`) is treated as the IPv4 address it is, and a
  zone ID (`fe80::1%eth0`) is ignored.
- One shared definition of "private" covers both families. For IPv6 it adds
  loopback, unspecified, link-local, unique local (`fc00::/7`), multicast
  and the other non-global ranges. GeoIP and threat intel lookups skip them.
- Automatic blocking uses `ip6tables` on Linux and `netsh` on Windows for
  IPv6. An IPv6 source is never blocked if it is loopback, unspecified,
  multicast, link-local, unique local or otherwise non-public, one of this
  machine's own addresses or its gateway, or whitelisted. The same applies
  to any prefix that contains one of them. With `ipv6.block_prefix: true`,
  NetSentry blocks the source's aggregation prefix instead of the single
  address, but only for a prefix of /48 or longer. Otherwise it falls back
  to the address.
- Manual blocks accept IPv6 addresses and prefixes up to /48. Zone IDs and
  bracketed addresses are refused.

### Output formats

- Addresses are always written in canonical form (compressed, lower case),
  and that is also how they are stored in the database. A query for an
  address in any spelling finds its events.
- Event details that name an address with a port write IPv6 as
  `[2606:4700::1]:443`.
- PCAP export file names replace each `:` with `-`
  (`SYN_FLOOD_2606-4700--1_...pcap`), so they are valid on Windows.
- SIEM: CEF puts IPv6 in `c6a2` (source) and `c6a3` (destination) instead of
  `src`/`dst`. RFC 5424 and JSON carry the address as is, and ECS puts it in
  `source.ip` / `destination.ip`.
- The dashboard and the Blocked IPs page wrap long addresses instead of
  cutting them off, with the full value shown on hover. The PDF report
  splits a long address across lines within its table column.

### Docker

`docker-compose.yml` uses host networking, which is what gives the
container the host's IPv6 addresses and link-local traffic; Docker's own
IPv6 settings for bridge networks don't need to be changed. On Docker
Desktop (Windows/macOS) "host" is Docker's VM, so neither IPv4 nor IPv6
traffic of the physical machine is visible there.

### Limitations

- Captures from a sensor that is not on the same segment cannot see NDP, RA
  or DHCPv6 attacks.
- An ESP header ends the extension header chain (everything after it is
  encrypted), so such packets are recorded without ports.
- The ML feature vector is unchanged, so models trained before 3.4.0 still
  load and score; aggregation only changes which packets a window counts.

---

## DNS Tunneling Detection

DNS tunneling encodes arbitrary data into DNS queries (and the responses to
them) so it can slip past firewalls that allow port 53 but little else —
it's a common channel for data exfiltration and for command-and-control
traffic to malware. NetSentry's `DNSTunnelDetector` (`src/detectors.py`)
inspects every outbound DNS *query* and scores it on four independent
signals; no single weak signal alerts on its own, but a strong one — or a
suspicious record type combined with any elevated signal — raises a
`DNS_TUNNEL` event that flows through notifications, PCAP export, the
whitelist, and auto-block exactly like every other detector. A per-source
`cooldown` keeps a sustained tunnel to one alert per interval.

Thresholds (under `dns_tunnel` in `config.yaml`):

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Turn the detector on/off. |
| `max_subdomain_length` | `50` | Flag a query whose longest subdomain label is longer than this. Encoded payloads need lots of characters, so tunnel labels are often near the 63-character DNS maximum. |
| `max_queries_per_minute` | `60` | Flag a source IP issuing more DNS queries than this within a rolling 60-second window. A tunnel has to send many queries to move any real volume of data. |
| `entropy_threshold` | `3.5` | Flag a subdomain whose Shannon entropy (bits per character) exceeds this. Real hostnames are mostly dictionary words (~3 bits); base32/base64/hex-encoded data looks far more random (4+ bits). |
| `suspicious_query_types` | `["TXT", "NULL", "CNAME"]` | Record types that can carry arbitrary data back to the client, so tunneling tools lean on them. Weighted, not decisive: a suspicious type only tips an alert when paired with another elevated signal. |
| `cooldown` | `60` | Seconds to wait before re-alerting on the same source IP. |

**Tuning guidance.** These defaults are deliberately sensitive and *will*
need per-network tuning. Legitimate traffic that can trip them includes:

- **CDNs and cloud providers** (Akamai, CloudFront, Fastly, Azure) routinely
  use long, random-looking subdomain labels — raise `max_subdomain_length`
  (to ~70) and `entropy_threshold` (to ~4.0) if these dominate your false
  positives.
- **Anti-spam / reputation lookups** (DNSBLs), antivirus and EDR agents, and
  telemetry-heavy applications can each push a single host well past 60
  queries/minute — raise `max_queries_per_minute` for networks with busy
  servers, or add the offending hosts to the `whitelist`.
- Some services genuinely use lots of `TXT` lookups (SPF/DKIM checks, ACME
  domain validation) — drop `TXT` from `suspicious_query_types` if that's
  noisy in your environment.

Watch the alerts against known-good traffic for a while before wiring this
detector into auto-block, and prefer whitelisting known chatty hosts over
loosening the thresholds for everyone.

---

## TLS/HTTPS Anomaly Detection

Not every threat rides in on plaintext protocols — plenty of malware and C2
frameworks tunnel their traffic over TLS specifically because it blends in
with normal HTTPS. `TLSAnomalyDetector` (`src/detectors.py`) looks past the
encryption at what's still visible in the handshake itself: the client's
fingerprint and the server's certificate.

**JA3 fingerprinting.** [JA3](https://github.com/salesforce/ja3) hashes a
TLS client's ClientHello — its TLS version, cipher list, extensions,
elliptic curves, and elliptic curve point formats — into a single MD5
digest. That digest is stable for a given TLS library/config regardless of
which server it's talking to, so malware that reuses the same TLS stack
across infections produces the same JA3 hash every time — a solid IOC even
when the destination domain or IP changes daily. NetSentry computes the JA3
hash for every ClientHello it sees (`src/tls_parser.py`) and checks it
against a local blocklist file.

**Certificate checks.** Independently of JA3, every server certificate
NetSentry observes is checked for signs of hastily-stood-up infrastructure:

| Flag | Default | What it checks | Why it matters |
|---|---|---|---|
| `flag_self_signed` | `true` | Certificate issuer equals its subject | Legitimate public-facing services use a CA-issued cert; a self-signed one is cheap and instant to generate, which is exactly what a C2 server stood up in a hurry tends to use. |
| `flag_expired_certs` | `true` | Certificate is expired, or not yet valid | A currently-invalid certificate on a live connection means either broken infrastructure or something that was never meant to hold up to scrutiny — neither is a good sign. |
| `flag_short_validity_days` | `7` | Certificate's total validity period is shorter than this many days | Long-lived legitimate services get certs valid for months; malware operators generating disposable certs on the fly often mint them for just days, which shows up as an unusually short validity window. |
| `flag_recently_issued_days` | `2` | Certificate was issued more recently than this many days ago | C2 infrastructure is frequently stood up (and its cert generated) right before it's used, so a brand-new cert on a connection you're seeing for the first time is a meaningful correlation, even if each fact alone is weak. |

Any condition that fires — a blocklisted JA3 hash, or one or more
certificate flags — raises a `TLS_ANOMALY` event whose `details` spell out
exactly which condition(s) tripped. Like every other detector, it flows
through notifications, PCAP export, the whitelist, and auto-block, and
applies a per-source-IP `cooldown` so a sustained session doesn't produce an
alert per packet.

**Sourcing a JA3 blocklist.** NetSentry does **not** ship with a real list
of known-malicious JA3 hashes — threat intel like this goes stale quickly
and needs to come from a source you actively maintain. `data/ja3_blocklist.txt`
ships with only a placeholder line showing the expected format (one
lowercase MD5 hash per line, `#` for comments). A good place to start
building a real one is the
[Abuse.ch SSL Blacklist](https://sslbl.abuse.ch/), which publishes JA3
fingerprints tied to known malware/botnet C2 infrastructure; most other
threat intel platforms and MISP feeds that track JA3 indicators can be
exported into the same one-hash-per-line format. Point
`tls_anomaly.ja3_blocklist_path` at wherever you keep it (loaded once at
startup — restart NetSentry after updating the file).

Thresholds live under `tls_anomaly` in `config.yaml` — see the commented
example already in the shipped file for a looser tuning suited to
short-lived-cert-heavy environments (e.g. frequent ACME/Let's Encrypt
rotation).

---

## Machine Learning Anomaly Detection

Every other detector in NetSentry looks for one specific, known pattern —
too many ports, too many SYNs, a suspicious DNS name. `MLAnomalyDetector`
(`src/detectors.py`) takes a different approach: it scores each source IP's
overall traffic *shape* against a model trained on what your network
normally looks like, so it can flag things that don't match any fixed rule
without anyone having had to define that rule in advance.

**Opt-in and disabled by default.** Unlike every other detector,
`ml_anomaly.enabled` defaults to `false` and stays that way even if you
otherwise customize `config.yaml` — this detector is useless (and NetSentry
will say so in the logs, not fail silently) without a model trained on your
own traffic first. There's no generic pretrained model that would make sense
across arbitrary networks.

**Features.** Per source IP, `src/ml_features.py` accumulates traffic over a
rolling `feature_window_seconds` window and computes eight numbers from it —
no payload inspection, just the same header-level `PacketInfo` fields every
other detector already uses:

| # | Feature | Meaning |
|---|---|---|
| 0 | `packet_rate` | Packets/second from this source IP during the window |
| 1 | `unique_dst_ports` | Distinct destination ports contacted |
| 2 | `unique_dst_ips` | Distinct destination IPs contacted |
| 3 | `avg_packet_size` | Mean packet length in bytes |
| 4 | `tcp_ratio` | Share of packets that were TCP |
| 5 | `udp_ratio` | Share of packets that were UDP |
| 6 | `other_protocol_ratio` | Share that were neither (ARP, plain IP, etc.) |
| 7 | `syn_ratio` | Share of this window's TCP packets that were SYN-only (connection attempts) |

This exact order and meaning (`ml_features.FEATURE_NAMES`) is what has to
match between training and inference — the training script and
`MLAnomalyDetector` both import it from the same place rather than each
hard-coding their own copy.

**Training a model.** `scripts/train_ml_model.py` is a standalone script —
NetSentry itself never imports it, and it has no effect on startup whether
or not `ml_anomaly.enabled` is true. It builds a training dataset one of two
ways:

```bash
# From a CSV of pre-extracted features (columns = the 8 above, optional
# 'label' column of 0/1 for supervised random_forest training):
python scripts/train_ml_model.py --csv training_features.csv

# From your own captured traffic: reuses src/database.py's existing events
# table for weak labels (was this source IP ever flagged by another
# detector?), and NetSentry's own pcap_export feature (captures/ by default)
# for the actual packet data -- the database only stores alert events, not
# raw traffic, so there's no way to derive real feature vectors from it
# alone. Turn on pcap_export, capture some traffic, then:
python scripts/train_ml_model.py --db netsentry.db --pcap-dir captures/
```

Either way it trains an `IsolationForest` (unsupervised — the default) or a
`RandomForestClassifier` (supervised, needs labels covering both classes),
prints a summary (dataset size, feature count, and either the training-set
anomaly count for Isolation Forest or accuracy/precision/recall on a held-out
split for Random Forest), and saves the result with `joblib` to
`--model-path` (defaults to `ml_anomaly.model_path`, i.e.
`data/ml_model.joblib`). Run `python scripts/train_ml_model.py --help` for
every flag, including overriding the algorithm and `contamination`.

**Inference.** Once enabled, `MLAnomalyDetector` loads the model at startup.
If `model_path` doesn't exist or fails to load, it logs a clear warning
pointing at `scripts/train_ml_model.py` and disables itself for the run
rather than crashing NetSentry — the same pattern `TLSAnomalyDetector` uses
when its JA3 blocklist file is missing. Once loaded, each source IP's
feature window is scored as soon as it closes; a score below
`anomaly_score_threshold` raises an `ML_ANOMALY` event whose `details`
include the score and whichever raw features were most unusual against the
training set's mean/std (when the model bundle carries them, which it does
when trained via the script above). Like every other detector, it applies a
per-source-IP `cooldown` and flows through notifications, PCAP export, the
whitelist, and auto-block with no special-casing.

**Realistic expectations.** A model is only as good as what it was trained
on. Training on too little traffic, or traffic that isn't representative of
your network's normal behavior (e.g. a capture window that happens to miss
an entire class of everyday traffic), will produce a model that either
misses real anomalies or flags routine activity — retrain periodically as
your network's baseline changes, and treat `ML_ANOMALY` events as one more
signal to correlate against the rule-based detectors' more specific alerts,
not a replacement for them.

Thresholds live under `ml_anomaly` in `config.yaml` — see the commented
example already in the shipped file.

---

## Brute-Force Detection

Password-guessing attacks against remote login services — SSH, RDP, FTP,
Telnet, SMB, databases, VNC — show up on the wire as one source IP opening
connection after connection to the same login port. NetSentry's
`BruteForceDetector` (`src/detectors.py`) watches for exactly that and
raises a `BRUTE_FORCE` event that flows through notifications, PCAP export,
threat intelligence enrichment, the whitelist, auto-block, and the dashboard
charts exactly like every other detector.

It looks for two patterns within a sliding `window_seconds` window:

- **Single-target** — one source IP making too many attempts against one
  host:port, e.g.
  `SSH brute force: 34 attempts to 192.168.1.10:22 in 60s (threshold: 10); pattern: single-target`.
- **Multi-target** — one source IP spreading its attempts across many hosts
  and/or services, each target staying under the per-target threshold on
  purpose (credential spraying, or lateral movement after a foothold), e.g.
  `SSH/SMB brute force: 22 attempts across 9 targets in 60s (threshold: 20); pattern: multi-target; targets: ...`.

A per-source `cooldown` keeps a sustained attack to one alert per interval.

**Why only SYN packets count.** Only *new* TCP connection attempts are
counted: packets with the SYN flag set and ACK not set, sent to a monitored
destination port. Established-session traffic (ACK set) never counts. Most
brute-force tools open a fresh connection for every guess (or every few
guesses), while a legitimate user opens one connection and keeps using it.
If every packet counted, a single long SSH or RDP session would look like an
attack within seconds.

Settings (under `brute_force` in `config.yaml`):

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Turn the detector on/off. |
| `monitored_ports` | SSH 22, RDP 3389, FTP 21, Telnet 23, SMB 445, MySQL 3306, PostgreSQL 5432, VNC 5900 | Service name → port(s) whose connection attempts count as login attempts. The service name is what appears in alerts. Setting this key replaces the whole mapping, so list every service you want monitored. |
| `monitor_http` | `false` | Also monitor the web login ports in `http_ports`. Off by default: every ordinary page load opens fresh connections to the same ports, so web traffic is very noisy here. |
| `http_ports` | HTTP 80/8080, HTTPS 443 | Web ports to monitor when `monitor_http` is `true`. |
| `max_attempts` | `10` | New connection attempts from one source IP to one host:port within the window that trigger a single-target alert. |
| `window_seconds` | `60` | Length of the sliding window, in seconds. |
| `per_service_thresholds` | `{}` | Per-service override for `max_attempts`, keyed by service name (case-insensitive), e.g. `{RDP: 5, HTTP: 50}`. |
| `multi_target_threshold` | `20` | Attempts from one source IP across *all* monitored hosts/services within the window that trigger a multi-target alert (needs at least two distinct targets). |
| `cooldown` | `60` | Seconds to wait before re-alerting on the same source IP. |

To keep memory bounded under a flood of spoofed source IPs, the detector
tracks at most 10,000 keys per table and drops the least recently active one
first once that cap is reached.

**Tuning guidance.**

- **Servers that legitimately get many short connections** — Git over SSH,
  CI runners, monitoring/backup jobs, application servers with no connection
  pooling against MySQL/PostgreSQL — will trip the defaults. Raise
  `max_attempts` (or just that service's entry in `per_service_thresholds`),
  or add the known clients to the `whitelist`.
- **Keep sensitive services strict.** RDP and VNC rarely see bursts of
  legitimate connections, so a lower per-service threshold (e.g. `RDP: 5`)
  catches attacks sooner without much extra noise.
- **Leave `monitor_http` off unless you know your baseline.** Browsers open
  several parallel connections per page, so normal browsing easily crosses
  10 connections a minute to port 443. If you do enable it, give `HTTP`/
  `HTTPS` much higher `per_service_thresholds` and watch the alerts for a
  while first.
- **Multi-target alerts** can come from legitimate scanners, inventory or
  monitoring tools that touch many hosts. Whitelist those hosts rather than
  raising `multi_target_threshold` for everyone.

**Limitation.** NetSentry inspects packet headers only, never payloads, so
this detector counts *connection attempts*. It cannot see whether a login
actually failed. A burst of successful logins (or a client that reconnects
aggressively) looks the same as a burst of failed ones. For confirmed failed
logins, correlate with the service's own logs (e.g. `auth.log` for SSH, the
Windows Security log's event 4625 for RDP/SMB).

---

## ICMP Flood and Ping Sweep Detection

ICMP echo requests ("pings") are harmless one at a time, but two patterns
are worth knowing about. NetSentry's `ICMPDetector` (`src/detectors.py`)
watches for both, plus oversized pings, and raises a separate event type for
each, so the dashboard's distribution chart can tell reconnaissance apart
from flooding:

| Event type | Pattern | Example details |
|---|---|---|
| `ICMP_FLOOD` | **ICMP flood** — one source IP sending an abnormal volume of echo requests, trying to saturate a host or link | `ICMP flood: 240 echo requests in 10s (~24.0/s, threshold: 100)` |
| `PING_SWEEP` | **Ping sweep** — one source IP pinging many different hosts in a short time to find out which ones are alive; usually the first step of network reconnaissance | `Ping sweep: 38 distinct hosts probed in 30s (threshold: 15); recent hosts: [...]` |
| `ICMP_OVERSIZED` | **Oversized ping** — a single echo request far bigger than a normal ping (Linux sends 98 bytes, Windows 74), as used by ping-of-death style attacks or by tools that smuggle data through ICMP (ICMP tunneling) | `Oversized ICMP echo request: 1480 bytes to 10.0.0.2 (threshold: 1000 bytes)` |

`ICMP_FLOOD` and `PING_SWEEP` are critical events, ranked `low` like port
scans, so they flow through notifications, PCAP export, threat intelligence
enrichment, and auto-block exactly like every other detector's events.
`ICMP_OVERSIZED` is non-critical: a single big ping is often just a path-MTU
test. It's logged and shown on the dashboard, but it doesn't trigger
notifications, exports, lookups, or blocks. Whitelisted source IPs skip
detection entirely, as with every detector.

**Only echo requests count.** Echo replies (type 0) and ICMP error messages
(destination unreachable, time exceeded, ...) are what a host sends *back*.
If they counted, a busy server answering pings, or a router reporting
unreachable hosts, would look like the attacker.

**Internal sources are detected too.** A ping sweep from inside your own
network (a compromised workstation mapping the LAN) is a realistic
scenario, so private/local source IPs are detected and alerted on like any
other. Auto-block's existing safety rule still applies, though: it never
blocks private/local addresses, whatever the event.

A per-source `cooldown` keeps a sustained flood or sweep to one alert per
interval. It's tracked separately per event type, so an ongoing flood never
hides a sweep from the same IP. Memory stays bounded under a spoofed-source
flood: at most 10,000 source IPs are tracked (the least recently active one
is dropped first), with at most 10,000 timestamps and 1,000 destination
hosts kept per source.

Settings (under `icmp` in `config.yaml`):

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Turn the detector on/off. |
| `flood_max_packets` | `100` | Echo requests from one source IP within `flood_window_seconds` that trigger an `ICMP_FLOOD` alert. |
| `flood_window_seconds` | `10` | Length of the flood sliding window, in seconds. |
| `sweep_max_hosts` | `15` | Distinct destination IPs one source IP pings within `sweep_window_seconds` that trigger a `PING_SWEEP` alert. |
| `sweep_window_seconds` | `30` | Length of the sweep sliding window, in seconds. |
| `flag_large_packets` | `true` | Turn the `ICMP_OVERSIZED` check on/off. |
| `large_packet_bytes` | `1000` | Echo requests bigger than this many bytes trigger `ICMP_OVERSIZED`. This is the captured frame size, headers included. |
| `cooldown` | `60` | Seconds to wait before re-alerting on the same source IP, per event type. |

**Tuning guidance.**

- **Monitoring tools** like Nagios, Zabbix, PRTG, or Uptime Kuma ping many
  hosts every few seconds, which is exactly what a sweep looks like. Add the
  monitoring server(s) to the `whitelist`, and raise `sweep_max_hosts` if
  other hosts on the network legitimately ping many targets too.
- **Load balancers, health checkers, and network-diagnostic scripts** can
  send steady, fast pings to one target. Raise `flood_max_packets` (or
  whitelist them) if they trip the flood check.
- **Path-MTU discovery and jumbo-frame testing** deliberately send large
  pings. Raise `large_packet_bytes` above your MTU (e.g. `1600`, or `9100`
  with jumbo frames), or set `flag_large_packets: false`, if that's routine
  on your network.

**Limitation.** An ICMP flood big enough to saturate the link can drop
packets before NetSentry ever sees them, and capture itself can fall behind
under heavy load. Flood counts are therefore a lower bound on the real
volume, never an overestimate.

---

## DHCP Starvation and Rogue Server Detection

DHCP is how most devices get their IP address, default gateway, and DNS
servers, and it has no authentication at all. That makes two attacks
possible, and NetSentry's `DHCPDetector` (`src/detectors.py`) watches for
both, with a separate event type for each:

| Event type | Attack | Example details |
|---|---|---|
| `DHCP_STARVATION` | **DHCP starvation**: one machine floods the DHCP server with requests, each pretending to come from a different client MAC address, until the address pool is exhausted. New and returning devices then can't get an address at all, a denial of service. It's often the first step toward a rogue server too, since it knocks the real server out of the picture. Tools like Yersinia and DHCPStarv automate it. | `DHCP starvation: 87 distinct client MACs from aa:bb:cc:dd:ee:ff in 30s (threshold: 20); recent client MACs: [...]` |
| `ROGUE_DHCP_SERVER` | **Rogue DHCP server**: an unauthorized server answers clients' requests. Whoever wins the race hands out the client's network settings, so a rogue server can name itself as the default gateway or DNS server and put every client behind a man-in-the-middle. It can also be an innocent misconfiguration, such as a consumer router plugged in backwards. | `Rogue DHCP server 192.168.1.66 offered a lease (trusted: 192.168.1.1); client 11:22:33:44:55:66, server MAC de:ad:be:ef:00:01` |

Both are critical events, ranked `high` like ARP spoofing, so they flow
through notifications, PCAP export, and the dashboard exactly like every
other detector's events.

**How starvation is spotted.** Every DHCP request carries the client's own
hardware address in the `chaddr` field. A normal device only ever asks for
itself, so its Ethernet source MAC and its `chaddr` match, and it shows up
as a single client. Starvation tools fake a new `chaddr` for every request
while sending everything from the same network card, so NetSentry counts
the distinct `chaddr` values in DISCOVER and REQUEST messages per Ethernet
source MAC. Server replies (OFFER/ACK) never count. Neither do requests
forwarded by a DHCP relay agent (sent from UDP port 67 rather than the
client port 68), since a relay legitimately forwards every client's request
under its own MAC.

DISCOVERs are sent from `0.0.0.0`, because the client has no address yet.
Like ARP spoofing events, starvation events keep the packet's IP in the
`source_ip` field (`0.0.0.0` for a DISCOVER) and name the attacking MAC
address in the details. NetSentry never acts on `0.0.0.0` or any other
non-routable address: threat intelligence only looks up publicly routable
IPs, and auto-block never blocks private/local addresses. Rogue server
events use the server's IP as the source.

**How rogue servers are spotted.** Every OFFER and ACK is checked against
the trusted servers, using the server identifier (option 54), or the
packet's IP source if that option is missing. A server is trusted if it's:

1. listed in `trusted_servers`, or
2. covered by the global `whitelist`, the same way the whitelist exempts
   IPs everywhere else, or
3. learned automatically (see below), only when `trusted_servers` is empty.

**Trusted server learning, and its risk.** With `trusted_servers` empty and
`learn_trusted_server: true`, the first DHCP server that answers anyone
during the first `learning_seconds` of capture is trusted from then on, and
a warning is logged naming exactly which server (IP and MAC) was learned.
Any other server answering afterwards is reported as rogue. This is
convenient, but **if an attacker's rogue server is already running when
NetSentry starts, it may be the one that gets learned**, and the real server
is then reported as rogue instead. **Setting `trusted_servers` explicitly is
strongly recommended.** As soon as it's set, learning is switched off
entirely. Also note that whitelisted IPs skip detection entirely, so
learning never sees them. If you whitelist your DHCP server, list it in
`trusted_servers` too.

If nothing is trusted at all (learning is off, or no server answered during
the learning window), `alert_on_multiple_servers` falls back to alerting as
soon as a second distinct server answers within `server_window_seconds`. In
that mode NetSentry can't tell which server is the legitimate one, so each
server that keeps answering is reported.

A per-source `cooldown` keeps an ongoing attack to one alert per interval.
It's tracked per Ethernet source MAC for starvation and per server for rogue
servers, and separately per event type, so one alert never hides the
other. Memory stays bounded under a flood of fake requests: at most 10,000
source MACs and servers are tracked (the least recently active one is
dropped first), with at most 1,000 client MACs kept per source.

Settings (under `dhcp` in `config.yaml`):

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Turn the detector on/off. |
| `starvation_max_clients` | `20` | Distinct client MACs (`chaddr`) in DISCOVER/REQUEST messages from one Ethernet source MAC within `starvation_window_seconds` that trigger a `DHCP_STARVATION` alert. |
| `starvation_window_seconds` | `30` | Length of the starvation sliding window, in seconds. |
| `trusted_servers` | `[]` | Legitimate DHCP server IPs. Any other server answering raises `ROGUE_DHCP_SERVER`. Setting this disables learning. |
| `learn_trusted_server` | `true` | With no `trusted_servers`, trust the first server seen during the first `learning_seconds` of capture. |
| `learning_seconds` | `120` | Length of the learning window, counted from the first packet NetSentry captures. |
| `alert_on_multiple_servers` | `true` | With nothing trusted or learned, alert when more than one distinct server answers within `server_window_seconds`. |
| `server_window_seconds` | `300` | How long a server counts as "recently seen" for `alert_on_multiple_servers`. |
| `cooldown` | `60` | Seconds to wait before re-alerting on the same source MAC (starvation) or server (rogue), per event type. |

**Tuning guidance.**

- **List every legitimate DHCP server in `trusted_servers`.** That includes
  failover pairs and split-scope setups, where two servers answer every
  request. Otherwise the second one is reported as rogue.
- **Wireless repeaters, range extenders, and some bridges** forward many
  clients' DHCP requests under their own MAC address. If one trips the
  starvation check, raise `starvation_max_clients` above the number of
  clients behind it.
- **Virtualization hosts** normally give each VM its own MAC, so they don't
  trip the starvation check. Hosts that NAT their VMs' traffic behind one
  MAC can, so the same advice applies.

**Limitation.** DHCP DISCOVERs and OFFERs are broadcast, and broadcasts don't
cross routers, so NetSentry only sees DHCP traffic on the network segment
where it's listening: a host on the same VLAN, or a switch port mirroring
that VLAN. To cover several VLANs, capture on an interface (or mirror port)
in each of them. Requests a relay agent forwards to a server on another
segment are only visible there in their relayed, unicast form.

---

## Beaconing (C2) Detection

Once malware is running on a machine, it needs a way to receive orders. It
usually can't accept incoming connections (the machine sits behind NAT or
a firewall), so it calls out instead: every so often it connects to its
command-and-control (C2) server, asks "anything for me?", and goes back to
sleep. These check-ins are called **beacons**. A sleep timer is the
simplest way to schedule them, so a host that's beaconing tends to contact
the same destination over and over at a strikingly regular interval:
every 60 seconds, every 5 minutes, all day long. NetSentry's
`BeaconingDetector` (`src/detectors.py`) looks for exactly that rhythm.

| Event type | Pattern | Example details |
|---|---|---|
| `BEACONING` | One host connecting to the same destination IP and port at nearly constant intervals | `Beaconing: 192.168.1.20 -> 203.0.113.9:443 every ~60s (jitter 4%, 31 connections over 30 min); median interval 60.0s, mean 60.2s, threshold 15%, 1 missed beat` |

`BEACONING` is a critical event, ranked `high` like DNS tunneling and TLS
anomalies, so it flows through notifications, PCAP export, threat
intelligence enrichment (of the destination as well as the source),
auto-block, and the dashboard charts exactly like every other detector's
events.

**How the regularity check works.**

1. **Only new connections count.** For TCP that's a SYN without ACK, never
   the packets of an established session, so one long download is one
   connection, not thousands. UDP has no handshake, so the first packet to
   a (source IP, destination IP, destination port) triple after at least a
   second of silence starts a new connection.
2. **Bursts collapse.** Connections to the same triple less than a second
   apart count as one connection event, so an app that opens several
   parallel sockets at each check-in is one beat, not several.
3. **Intervals are measured.** Once a triple has `min_connections` events
   within `observation_window_seconds`, the time between each pair of
   consecutive events is measured. Intervals outside `min_interval_seconds`
   to `max_interval_seconds` are dropped, so rapid bursts and very slow
   patterns are ignored rather than counted against the beat.
4. **Missed beats and outliers are tolerated.** The remaining intervals are
   compared against their **median**. An interval close to the median is
   on-beat. One close to two or three times the median is a beat (or two)
   that never arrived, for example because the laptop was briefly offline,
   and counts as on-beat too. An interval that fits neither, like a one-off
   manual visit to the same site, is set aside instead of failing the whole
   series. At least 80% of the intervals must be on-beat. "Close" means
   within ±2× `max_jitter_ratio` of the median (±30% by default, capped at
   ±50%).
5. **Jitter decides.** The **coefficient of variation** of the on-beat
   intervals (standard deviation divided by mean) is the *jitter*: 0% for a
   perfect metronome, around 10% for a beat that wanders a few seconds
   either way, 50% or more for ordinary human browsing. The triple alerts
   when the jitter is at or below `max_jitter_ratio`.

The statistics use Python's standard `statistics` module and are
re-computed at most once every `evaluate_every_seconds` per triple, not on
every packet.

**What's skipped.**

- Traffic where **both ends are internal** (private, loopback, link-local,
  CGNAT and documentation ranges, broadcast, and multicast). Beaconing
  detection is mainly about internal hosts calling out to the internet. Set
  `include_internal: true` to check internal-to-internal traffic too, for
  example a compromised host calling an internal pivot. Traffic with at
  least one public end is always checked.
- Ports in `ignore_ports`, on either end of the connection. The defaults
  cover protocols that are periodic by nature: DNS (53), NTP (123), DHCP
  (67/68), mDNS (5353) and SSDP (1900).
- Destinations in `ignore_destinations` (exact IPs or CIDR ranges).
- Whitelisted source IPs, which skip detection entirely as with every
  detector.

A `cooldown` (an hour by default) is tracked per (source IP, destination
IP, destination port) triple, so an ongoing beacon is reported once per
interval, and one beacon never hides a second one from the same host.
Memory stays bounded under scanning or spoofed traffic: at most 10,000
triples are tracked (the least recently active one is dropped first),
triples with no new connection within the observation window are
forgotten, and at most 1,000 connection times are kept per triple.

**Auto-block and beaconing.** Beaconing events follow the existing
`auto_block` rules with no special treatment. The event's source IP is the
host doing the beaconing, so a block would cut that machine off, which may
or may not be what you want for a machine that's possibly infected. In
practice:

- An internal source (the usual case) is a private address, and auto-block
  never blocks private/local addresses. Beaconing from inside your network
  is therefore alerted on, but never blocked. Threat intelligence lookups
  skip private addresses the same way.
- A public source (for example, NetSentry running on a host with a public
  address, or an internet host contacting yours on a timer) is blocked
  when `auto_block` is enabled and `min_severity` is `high` or lower, like
  any other `high` event. If you don't want that, raise `min_severity` to
  `critical`.

The destination, which is the likely C2 server, appears in the event
details, and [threat intelligence](#threat-intelligence-lookups) looks it
up when it's a public address. It isn't blocked automatically, because
auto-block only acts on an event's source IP.

Settings (under `beaconing` in `config.yaml`):

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Turn the detector on/off. |
| `min_connections` | `12` | Connection events to one (source IP, destination IP, destination port) triple needed before it's evaluated at all. |
| `observation_window_seconds` | `3600` | How far back connection timestamps are kept, in seconds. |
| `max_jitter_ratio` | `0.15` | Maximum coefficient of variation (standard deviation / mean) of the intervals for them to count as regular. `0.15` = 15%. Also sets the on-beat tolerance band (±2× this value around the median). |
| `min_interval_seconds` | `5` | Intervals shorter than this are ignored. |
| `max_interval_seconds` | `900` | Intervals longer than this are ignored. |
| `ignore_ports` | `[53, 123, 67, 68, 5353, 1900]` | Ports that are periodic by nature, skipped on either end of the connection. Setting this replaces the whole list. |
| `ignore_destinations` | `[]` | Known periodic destinations, as exact IPs or CIDR ranges. |
| `include_internal` | `false` | Also check traffic where both ends are internal. |
| `evaluate_every_seconds` | `30` | Minimum time between two evaluations of the same triple. |
| `cooldown` | `3600` | Seconds to wait before re-alerting on the same triple. |

**Expect false positives, and tune them away.** Plenty of legitimate
software also calls home on a timer: update checkers, cloud sync clients
(OneDrive, Dropbox, Google Drive), chat and email apps polling for new
messages, telemetry, antivirus signature checks, NTP, VPN keepalives, and
monitoring or backup agents. The first days on a new network will surface
some of these. Look at each alert, confirm the destination belongs to
software you expect, and add it to `ignore_destinations` (a CIDR range
covers a vendor with many addresses). Other tuning knobs:

- **Raise `min_connections`** (and `observation_window_seconds` with it) to
  only alert on beacons that have been running for longer. This means
  fewer false positives, but slower detection.
- **Lower `max_jitter_ratio`** to only flag near-perfect timers. Raise it
  to catch beacons with some randomization, at the cost of more legitimate
  pollers matching.
- **Raise `max_interval_seconds`** to catch slow beacons (some malware
  checks in only every 30-60 minutes). Raise `observation_window_seconds`
  so that `min_connections` beats still fit inside it.
- **Raise `cooldown`** if a known-but-not-yet-ignored beacon keeps
  re-alerting.

**Limitations.**

- Modern C2 frameworks add random **jitter** to their sleep timer
  precisely to defeat this kind of check. With a large jitter setting
  (say 30-50%), the intervals stop looking regular, and this detector won't
  catch them without loosening `max_jitter_ratio` to a level that also
  matches lots of legitimate software. It reliably catches low-jitter
  beacons, and it works best alongside
  [TLS/HTTPS Anomaly Detection](#tlshttps-anomaly-detection) (known-bad
  JA3 fingerprints and certificates) and
  [Threat Intelligence Lookups](#threat-intelligence-lookups).
- NetSentry inspects **headers only**. It sees when connections happen and
  where they go, not what's inside them, so it can't tell a malicious
  check-in from a legitimate poll by content. That's why every alert needs
  a human look before acting on it.
- Beacons sent through a shared proxy, or through a cloud or CDN front
  (domain fronting), all appear to go to the proxy's or CDN's address. They
  can be hidden among, or mistaken for, other traffic to that address.

---

## Data Exfiltration Detection

Stealing data is often the whole point of an intrusion. At some point, a
compromised machine has to push what it collected (documents, database
dumps, credentials, source code) out to a server the attacker controls.
That usually looks different from what the machine normally does: far
more data going out than usual, a lot of it to one place, and much more
sent than received. NetSentry's `ExfiltrationDetector`
(`src/detectors.py`) measures exactly that, per internal host.

| Event type | Pattern | Example details |
|---|---|---|
| `DATA_EXFILTRATION` | An internal host sending an abnormally large amount of data to external destinations | `Possible exfiltration: 192.168.1.20 sent 412 MB to 3 external hosts in 300s, 398 MB of it to 203.0.113.9 (out/in ratio 38, 6.2x its baseline); triggered: total volume over 100 MB; over 50 MB to one destination; out/in ratio over 10; over 5x its baseline` |

`DATA_EXFILTRATION` is a critical event, ranked `high` like DNS tunneling
(its covert counterpart), so it flows through notifications, PCAP export,
threat intelligence enrichment, auto-block, and the dashboard charts
exactly like every other detector's events. The event's source IP is the
internal host. The destination it sent the most to is named in the details,
and [threat intelligence](#threat-intelligence-lookups) looks up that
destination, since it's the address worth knowing about.

**What's measured.** A packet counts as **outbound** when its source is
internal (private, loopback, link-local, and other non-public ranges) and
its destination is a public address. It counts as **inbound** the other way
round, but only from an external IP the internal host has itself sent data
to. Internal-to-internal traffic (including multicast and broadcast) and
public-to-public traffic are ignored. Each packet counts with its IP length
(IP header plus payload), or the captured frame size when that isn't
available. For each internal host, NetSentry keeps 10-second buckets of
outbound bytes, outbound bytes per destination, and inbound bytes over a
sliding `window_seconds` window, rather than a record of every packet.

**The four conditions.** Any of these raises an event, and the details say
which one(s) fired:

1. **Total volume:** the host sent more than `max_outbound_mb` to external
   destinations within the window.
2. **Single destination:** the host sent more than
   `max_single_destination_mb` to one external IP within the window.
3. **Out/in ratio:** once the host has sent at least `min_bytes_for_ratio`,
   it sent more than `min_out_in_ratio` times what it received from those
   destinations. Browsing, downloads, streaming, and video calls all
   receive at least as much as they send, so this is upload-heavy
   behaviour by definition. A big download never trips it.
4. **Baseline:** the host sent more than `baseline_multiplier` times its own
   normal level for a window (see below), once the baseline is trusted.
   This check also needs at least `min_bytes_for_ratio` outbound, so a host
   that normally sends next to nothing can't trip it with an ordinary
   upload.

**How the baseline works.** Every host learns its own normal level. Its
traffic is split into consecutive `window_seconds` periods, and the
outbound volume of each completed period feeds an exponentially weighted
moving average, so recent periods count most and old ones fade out. Only
periods in which the host sent something are learned, so a quiet night
doesn't make the next morning look anomalous. The baseline is only used
once `baseline_min_samples` periods have been learned (two hours with the
defaults). **A period in which any condition fired is never learned.**
Otherwise a long-running exfiltration would gradually raise the baseline
until the theft itself looked normal. The baseline lives in memory, so it
starts over when NetSentry restarts.

A per-source `cooldown` keeps an ongoing transfer to one alert per
interval. It's tracked separately for each of the four conditions, so an
upload that first trips the ratio check still raises a new alert when it
grows past the single-destination limit. Memory stays bounded: at most
10,000 internal hosts are tracked (the least recently active one is
dropped first), and at most 100 destinations per host. When a host is at
that limit, the destination with the least volume in the window makes room
for a new one, so the biggest destinations are always kept. Buckets older
than the window are dropped as new traffic arrives.

**Auto-block and exfiltration.** Exfiltration events follow the existing
`auto_block` rules with no special treatment. Their source is normally an
internal host with a private address, and auto-block never blocks
private/local addresses, so **auto-block won't act on these events, by
design**: cutting off one of your own machines automatically is a decision
to make by hand. The external destination isn't blocked automatically
either, because auto-block only acts on an event's source IP. To stop an
ongoing transfer, block the destination (or isolate the host) yourself.

Settings (under `exfiltration` in `config.yaml`; a megabyte here is
1,048,576 bytes):

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Turn the detector on/off. |
| `window_seconds` | `300` | Sliding window outbound volume is measured over, in seconds. Also the length of one baseline period. |
| `max_outbound_mb` | `100` | Outbound megabytes from one internal host to all external destinations within the window that trigger an alert. |
| `max_single_destination_mb` | `50` | Outbound megabytes from one internal host to a single external IP within the window that trigger an alert. |
| `min_out_in_ratio` | `10` | Outbound/inbound byte ratio above which the traffic counts as upload-heavy. |
| `min_bytes_for_ratio` | `10485760` | Outbound bytes (10 MB) before the ratio and baseline checks apply, to avoid noise on small transfers. |
| `baseline_enabled` | `true` | Also alert when a host's outbound volume is far above its own learned normal level. |
| `baseline_multiplier` | `5.0` | How many times above the host's moving average counts as anomalous. |
| `baseline_min_samples` | `24` | Number of learned periods before the baseline is trusted. |
| `ignore_destinations` | `[]` | Known heavy-upload destinations (exact IPs or CIDR ranges), such as backup services or cloud storage. |
| `ignore_ports` | `[]` | Ports to skip, on either end of the connection. |
| `cooldown` | `300` | Seconds to wait before re-alerting on the same source IP, per condition. |

**Expect false positives, and tune them away.** Lots of legitimate
activity sends large amounts of data out: cloud backups, uploads to video
platforms, photo and file sync clients (OneDrive, Dropbox, Google Drive,
iCloud), software deployments and container image pushes, large email
attachments, and video conferencing with screen sharing. Watch the alerts
for a while on your own network, then:

- **Add known destinations to `ignore_destinations`.** Use a CIDR range for
  a provider with many addresses, e.g. your backup provider or artifact
  registry. Whitelist a host entirely (the global `whitelist`) only if
  everything it sends is expected, such as a dedicated backup server.
- **Raise `max_outbound_mb` and `max_single_destination_mb`** for hosts on
  fast links that routinely move a lot of data.
- **Raise `min_bytes_for_ratio` or `min_out_in_ratio`** if ordinary uploads
  (a 20 MB attachment, a small file sync) keep tripping the ratio check.
- **Tune the baseline:** raise `baseline_multiplier` if hosts with bursty
  but normal traffic trip it, and raise `baseline_min_samples` (e.g. a full
  day of periods) so the baseline has seen a whole working day before it's
  trusted.
- **Use `ignore_ports`** for upload protocols you expect, such as `873`
  (rsync) to an offsite backup.

**Limitations.**

- NetSentry sees **volume and destinations, not content**. Most traffic is
  encrypted anyway, so it can't tell a stolen database from a holiday
  video. Every alert needs a human look before acting on it.
- **Slow-and-low exfiltration isn't caught.** Data leaked a little at a
  time, staying under every threshold and close to the host's normal level,
  looks like normal traffic. DNS-based exfiltration is covered separately by
  [DNS Tunneling Detection](#dns-tunneling-detection).
- Traffic is counted **per packet seen on the monitored interface**. On a
  saturated link, or when capture falls behind, packets are dropped before
  NetSentry sees them, so volumes can be undercounted, never overcounted.
  Uploads that don't pass the monitored interface (another network path,
  or a VPN tunnel whose outer packets go to a single VPN server) are
  invisible or show up as traffic to the VPN server.

---

## Plugins

Plugins let you add detectors of your own without changing NetSentry. A
plugin is a small Python file (or a folder of them) that receives every
captured packet as a read-only view and returns events. Those events go
everywhere built-in events go: the database, the dashboard, charts and
live stream, reports and SIEM destinations. Plugins are **off by
default**, and with `plugins.enabled: false` no plugin code is imported at
all.

### Quick start

1. `python main.py --new-plugin port_watch` writes a skeleton to
   `plugins/port_watch.py`. It never overwrites an existing file. Or
   copy one of the tested examples from
   [examples/plugins/](examples/plugins/): `telnet_watch` or
   `rare_port_watch`.
2. Edit its `process_packet()`.
3. In `config.yaml`, set `plugins.enabled: true` and add
   `- name: port_watch` (with its own `config:` settings) under
   `plugins.load`. Only listed plugins are ever loaded.
4. Run `python main.py --check-plugins`. It loads the plugin with every
   startup check, runs its self-test and synthetic packets, and prints
   PASS or FAIL.
5. Run `python main.py --plugins-hash port_watch`, put the printed
   `sha256:` in its `load` entry, and restart NetSentry.

### Trust model

**A plugin is trusted code with NetSentry's full privileges.** It runs
inside NetSentry's process, usually as root or Administrator, because
packet capture needs it. It is **not sandboxed**: it could read your
database, change your firewall or send data anywhere.

- Load only plugins you have read, from people you trust.
- Pin each one to its SHA-256 hash, so a changed file is refused. Turn on
  `plugins.require_hash: true` to refuse unpinned plugins altogether.
- NetSentry imports exactly the bytes it hashed.

Before loading a plugin, NetSentry checks:

- its name;
- that its path stays inside the plugin directory, with no symlinks;
- on Linux and macOS, the ownership and permissions of the file and its
  directory.

It logs a privilege warning at startup whenever plugins are loaded.

### What the plugin API does not allow

The API gives a plugin a packet view, its own settings, a logger, a
clock, address helpers and a small state file. It does not give access to
the database, the configuration, notifications, the firewall, the
dashboard or raw packet payloads. A plugin also:

- can only report event types it declared. They are stored as
  `plugin_<name>_<type>`, so they can never pass as built-in events.
- has its event addresses, details and severities validated and
  sanitized by NetSentry before anything sees them.
- passes through NetSentry's whitelist, cooldowns and a per-plugin rate
  limit.
- can't raise its own importance. Plugin events get no notifications,
  PCAP export or threat intel lookups unless its `load` entry sets
  `treat_as_critical: true`. They never reach automatic blocking unless
  it sets `allow_auto_block: true`, and the never-block rules apply
  either way.
- can't be loaded, uploaded or edited from the dashboard. The Plugins
  panel and `/api/plugins` only show status, and the panel's one action
  lets an admin disable a running plugin for the current run.

Because plugins are trusted code, a plugin that imports NetSentry's
modules directly can still reach anything. The API limits what plugins
are handed, not what they can do.

### The circuit breaker

Every call into a plugin is timed and wrapped, so an exception never
crashes NetSentry. A plugin is disabled for the rest of the run, with the
reason logged and shown on the dashboard, when either of these happens:

- it raises more than `max_errors` exceptions (default 10) within
  `error_window_seconds` (default 300);
- it is slower than `max_avg_ms_per_packet` (default 1.0 ms) on average
  over windows of 1,000 calls.

What it can't catch is a call that never returns: Python can't interrupt
it, so a hung plugin stalls packet processing.

### Platform notes

- On Windows the ownership and permission checks are skipped, because
  POSIX mode bits don't describe Windows ACLs. Protect the plugin
  directory with NTFS permissions yourself.
- The desktop app doesn't load plugins. Only `main.py` does.
- In Docker, plugins are never part of the image: mount them read-only
  (see `docker-compose.yml`).

**More:** [docs/plugins.md](docs/plugins.md) covers writing, testing and
debugging plugins. [docs/plugin-design.md](docs/plugin-design.md) covers
the threat model and design.

---

## Performance

NetSentry processes packets on one thread. A benchmark suite in
`benchmarks/` measures each stage on deterministic synthetic traffic,
with no capture, no firewall changes and no network access:

```bash
python -m benchmarks run --quick          # under a minute
python -m benchmarks run --full           # the published numbers (about 35 minutes here)
python -m benchmarks profile --quick      # where the time goes (cProfile)
python -m benchmarks compare A.json B.json
```

Each run writes a JSON result with the machine and the raw samples, and
a text and Markdown report beside it. `make bench-quick`, `bench`,
`bench-full`, `bench-profile` and `bench-compare` do the same.

Measured on an Apple M4 (10 cores), macOS 27.3 arm64, CPython 3.13.18,
`--full`, seed 20261224:

| What | Result |
|---|---|
| Full pipeline, all default detectors, `benign_mix` | 33,634 packets/s on one core |
| Scapy parsing of raw frames, `benign_mix` | 6,846 packets/s |
| Database insert (one commit per event) | 2,100 events/s |
| Dashboard event list, 1,000,000 stored events | 0.8 ms |
| Packet to event in `/api/events` (median) | 0.83 ms |
| Every detector's tables under a 3,000,000-packet spoofed flood | at or below their 10,000-entry caps |

Tuning, in order of effect:

- Scapy's parsing, not detection, is the limit on a busy link: size a
  sensor by the parsing figure.
- Turn off detectors you don't need; `exfiltration`, `port_scan` and a
  large ML model cost the most.
- Whitelist busy trusted sources: they skip detection.
- Prune old events if the dashboard is slow: its counts and timelines
  grow with the table.
- Keep plugins few and cheap: the first one costs about 6 µs per packet.
- [Incident correlation](#incident-correlation) costs about 0.7 ms per
  stored event (not per packet), a little more than storing it: it matters
  only with hundreds of events per second.
- The [device inventory](#device-discovery) adds about 11 µs per packet with
  5,000 active devices, against about 150 µs for parsing one.

**More:** [docs/performance.md](docs/performance.md) has every table, the
limits of these numbers and a safe recipe for measuring capture on your
own network; [docs/performance-design.md](docs/performance-design.md) the
method.

---

## Testing

The full test suite runs entirely offline against synthetic packet data —
no live capture, no root/Administrator privileges, and no real network
required.

```bash
pip install -r requirements-dev.txt
pytest -q
```

Each detector has a dedicated test file (`tests/test_<detector>.py`)
covering both the "should not alert" and "should alert" paths, plus edge
cases like sliding-window expiry, per-IP isolation, and (for the DNS tunnel
detector) each scoring signal in isolation. `tests/test_sniffer.py`
crafts real Scapy packets in memory to validate packet parsing without
touching a network interface. `tests/test_ml_anomaly.py` fits tiny synthetic
IsolationForest/RandomForestClassifier models inline (a handful of data
points, no real training run) rather than depending on
`scripts/train_ml_model.py` or a shipped model file.
The SIEM forwarding tests (`tests/test_siem_*.py`) talk to collectors
listening on 127.0.0.1 and to a throwaway CA generated for the run, with
a fake clock instead of real backoff delays, so nothing leaves the
machine. The Slack and Teams tests (`tests/test_webhook_*.py`,
`tests/test_notify_cli.py`) fake every HTTP request and every wait, so
they never contact Slack, Teams or any other host.
The benchmark tests (`tests/test_bench_*.py`) run the benchmark code on
tiny counts with fake clocks: they check the traffic generator, the
statistics, the result files, `compare` and every benchmark end to end,
without timing anything or reaching outside the machine.

---

## Development and CI

### Setting up

```bash
git clone https://github.com/Deipedra34/NetSentry.git
cd NetSentry
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
pre-commit install               # optional (Python 3.11+): ruff and the hygiene checks on every commit
```

`requirements-dev.txt` adds the test, lint, type-checking and security
tools to the runtime requirements, pinned to the versions CI uses.

### Running the checks locally

The Makefile runs exactly what CI runs. Without `make` (on Windows, for
example), run the command next to each target directly:

| Target | Command | What it checks |
|---|---|---|
| `make test` | `python -m pytest -q` | the test suite |
| `make coverage` | `python -m pytest -q --cov --cov-report=term --cov-report=xml` | the tests with branch coverage; fails below 95% |
| `make lint` | `python -m ruff check .` | pycodestyle, pyflakes, import order, bugbear and pyupgrade rules |
| `make typecheck` | `python -m mypy` | types in `src/`, `main.py` and `benchmarks/` |
| `make security` | `python -m bandit -q -c pyproject.toml -r src main.py scripts docker benchmarks` | common security mistakes |
| `make audit` | `python -m pip_audit -r requirements.txt --ignore-vuln CVE-2026-137940` | known vulnerabilities in the dependencies (needs network access); the one ignored ID has no fixed release and is unreachable from NetSentry (see below) |
| `make version-check` | `python scripts/check_version.py` | the version is a semantic version with a CHANGELOG.md section |
| `make check` | all of lint, typecheck, security and test | |
| `make bench-quick` | `python -m benchmarks run --quick --output-dir benchmark-results` | the performance benchmarks in under a minute (see [Performance](#performance)) |

`pre-commit run --all-files` runs the pre-commit hooks on every file. The
tool settings live in `pyproject.toml`, `.pre-commit-config.yaml` and
`.hadolint.yaml`.

### What the workflows do

All workflows run with read-only permissions unless a job needs more, pin
every action to a commit SHA, and never use secrets other than the
workflow's own `GITHUB_TOKEN`.

- **CI** (`.github/workflows/ci.yml`), on every push to `main` and every
  pull request:
  - ruff, mypy, bandit and pip-audit. pip-audit ignores only advisories
    that have no fixed release yet and whose code NetSentry never reaches,
    each listed with its reason in `ci.yml`: today CVE-2026-137940, in
    Pillow's `ImageMath` divide and modulo, which neither NetSentry nor
    reportlab uses;
  - the test suite on Python 3.10, 3.11, 3.12, 3.13 and 3.14 on Linux, and
    on 3.10 and 3.14 on Windows;
  - a coverage run that uploads `coverage.xml` and fails below 95%;
  - the version consistency check and actionlint for the workflow files;
  - the Docker image build and a smoke test: the container is started in
    dashboard-only mode (`--web-only`, no added capabilities) until its
    health check passes, and the dashboard is requested once;
  - hadolint for the Dockerfile and `docker compose config` for
    `docker-compose.yml`.

  Nothing in CI needs administrator rights, a capture driver or real
  traffic; live packet capture isn't tested there.
- **macOS tests** (`.github/workflows/macos.yml`), started by hand from the
  Actions tab: the test suite on Python 3.10 and 3.14 on macOS. It's kept
  out of CI because GitHub's macOS runners are often short of capacity,
  and a job that waits too long for one is cancelled and marks the commit
  as failed.
- **CodeQL** (`.github/workflows/codeql.yml`): code scanning of the Python
  code on pushes, pull requests and weekly. Findings appear under the
  repository's Security tab.
- **Benchmarks** (`.github/workflows/benchmark.yml`), started by hand
  (with an optional `base_ref` and `scale`) or weekly on Mondays, never on
  pull requests and never a required check: the `--quick` benchmarks on a
  base commit (by default the latest release tag before it) and on the
  current one, on the same runner, compared in the job summary and
  uploaded as an artifact. Without a release tag only the current commit
  runs. A regression is a warning, not a failure: shared runners are
  noisy, so measure locally before believing one. Only a real error, such
  as a crash or a missing result, fails the job.
- **Release** (`.github/workflows/release.yml`): see below.

### Releases and the Docker image

1. Update `__version__` in `src/__init__.py` and move the
   `[Unreleased]` entries in `CHANGELOG.md` to a section for the new
   version. `make version-check` should pass.
2. Tag the commit and push the tag:

   ```bash
   git tag -a v3.3.0 -m "NetSentry v3.3.0"
   git push origin v3.3.0
   ```

The release workflow then:

- checks that the tag matches the version in `src/__init__.py`, and stops
  if it doesn't;
- runs the test suite again;
- packages the tagged source with `git archive` (`.tar.gz`, `.zip` and
  `SHA256SUMS`);
- publishes the image to `ghcr.io/deipedra34/netsentry` with the tags
  `3.3.0`, `3.3`, `3`, `latest` and `sha-<commit>`, OCI labels, an SPDX
  SBOM and a signed build provenance attestation
  (`gh attestation verify oci://ghcr.io/deipedra34/netsentry:3.3.0 --owner Deipedra34`).
  A pre-release tag such as `v3.4.0-rc.1` gets only its own tag and the
  SHA tag, never `latest`;
- attaches the archives and the SBOM to the GitHub release for the tag.
  Release notes are written by hand: an existing release keeps its title
  and notes, and if there is none yet, a **draft** is created for you to
  write up and publish.

Nothing is published for a tag that fails a check, and the workflow
doesn't run in forks.

### Dependabot

`.github/dependabot.yml` checks pip packages, the GitHub Actions (their
SHA pins included) and the Docker base image once a week, on Mondays.
Minor and patch updates of each kind arrive together as one pull request;
major updates come one at a time. Each kind has a limit on open pull
requests, and the commit messages start with `deps`, `ci` or `docker`.

---

## How each detector works

All twelve live in `src/detectors.py`:

- **Port Scan** (`PortScanDetector`): maintains a per-source-IP map of
  `{port: last_seen_timestamp}`, prunes entries older than the configured
  window on every packet, and alerts once the number of live entries
  reaches the threshold.
- **ARP Spoofing** (`ArpSpoofDetector`): maintains a per-IP map of
  `{MAC: last_seen_timestamp}` from observed ARP traffic; alerts as soon as
  a second MAC appears for the same IP.
- **SYN Flood** (`DosDetector`): maintains a per-source-IP sliding-window
  deque of SYN packet timestamps; alerts once the count within the window
  crosses the threshold.
- **Traffic Anomaly** (`TrafficAnomalyDetector`): buckets *all* traffic into
  fixed-size time windows, keeps a rolling average of the last *N* completed
  windows as a baseline, and alerts when a window's packet count exceeds
  `multiplier × baseline average`.
- **DNS Tunneling** (`DNSTunnelDetector`): for each DNS query, measures the
  longest subdomain label length, the Shannon entropy of the subdomain, the
  source IP's query rate over a rolling 60s window, and the record type;
  combines those into a score and alerts once it crosses the trigger
  threshold, naming the signals that fired. See
  [DNS Tunneling Detection](#dns-tunneling-detection) for tuning.
- **TLS/HTTPS Anomaly** (`TLSAnomalyDetector`): checks a ClientHello's JA3
  fingerprint against a local blocklist, and a server certificate's
  issuer/subject/validity against four independent red flags (self-signed,
  expired, short-lived, recently issued); alerts if any condition fires,
  naming which one(s). See
  [TLS/HTTPS Anomaly Detection](#tlshttps-anomaly-detection) for tuning.
- **ML Anomaly Detection** (`MLAnomalyDetector`): accumulates each source
  IP's traffic into a rolling feature window (`src/ml_features.py`), scores
  the resulting vector against an offline-trained Isolation Forest or Random
  Forest model once the window closes, and alerts when the score crosses
  `anomaly_score_threshold`. Disabled by default and no-ops if no model is
  loaded. See
  [Machine Learning Anomaly Detection](#machine-learning-anomaly-detection)
  for training and tuning.
- **Brute-Force Login Attempts** (`BruteForceDetector`): counts only new
  TCP connection attempts (SYN without ACK) to monitored login ports, in
  per-(source IP, destination IP, port) and per-source-IP sliding-window
  deques; alerts when one target crosses `max_attempts` (single-target)
  or the source's attempts across all targets cross
  `multi_target_threshold` (multi-target). See
  [Brute-Force Detection](#brute-force-detection) for tuning.
- **ICMP Flood / Ping Sweep** (`ICMPDetector`): looks only at ICMP echo
  requests (type 8); keeps a per-source-IP sliding-window deque of
  request timestamps (flood) and a per-source-IP map of
  `{destination IP: last_seen_timestamp}` (sweep), and checks each
  request's size against `large_packet_bytes`. Each pattern raises its
  own event type with its own per-source cooldown. See
  [ICMP Flood and Ping Sweep Detection](#icmp-flood-and-ping-sweep-detection)
  for tuning.
- **DHCP Starvation / Rogue DHCP Server** (`DHCPDetector`): keeps a
  per-source-MAC map of `{client MAC (chaddr): last_seen_timestamp}` from
  DISCOVER/REQUEST messages and alerts once it holds too many distinct
  clients within the window; checks every OFFER/ACK's server identifier
  against the trusted (configured, whitelisted, or learned) servers. See
  [DHCP Starvation and Rogue Server Detection](#dhcp-starvation-and-rogue-server-detection)
  for tuning.
- **Beaconing (C2)** (`BeaconingDetector`): keeps a per-(source IP,
  destination IP, destination port) deque of new-connection times (TCP SYN,
  or the first UDP packet after a gap, with bursts collapsed), and every
  `evaluate_every_seconds` measures the intervals between them. Missed
  beats and outliers are tolerated by comparing each interval against the
  median. It alerts when the coefficient of variation of the on-beat
  intervals is at or below `max_jitter_ratio`. See
  [Beaconing (C2) Detection](#beaconing-c2-detection) for tuning.
- **Data Exfiltration** (`ExfiltrationDetector`): for each internal host,
  keeps 10-second buckets of outbound bytes to external destinations
  (total and per destination) and inbound bytes back from them over a
  sliding window, plus an exponentially weighted moving average of its
  outbound volume per window. It alerts on high total volume, high volume
  to one destination, a high out/in ratio, or volume far above the host's
  own baseline. See
  [Data Exfiltration Detection](#data-exfiltration-detection) for tuning.

All detectors implement per-source cooldowns so a sustained attack produces
one alert per cooldown period rather than one per packet.

---

## License

[MIT](LICENSE)

---

<p align="center"><i>-by Deipedra</i></p>
