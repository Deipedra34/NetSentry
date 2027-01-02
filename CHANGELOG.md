# Changelog

All notable changes to NetSentry are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and NetSentry uses
[Semantic Versioning](https://semver.org/). Dates are the release tags'
dates; the entries are taken from the commit history of each tag.

## [Unreleased]

## [3.9.0] - 2027-01-02

### Added

- **Device discovery**, on by default: an inventory of the devices on the
  monitored segment with their IP addresses, vendor, roles, TCP services,
  an OS hint and when they were seen. It is passive: it reads the packets
  NetSentry captures anyway and never sends one. See `docs/assets.md` and
  `docs/assets-design.md`.
- A `NEW_DEVICE` event for a device that is new after the learning period
  (24 hours per segment), and a `MAC_FLOODING` event when more new MAC
  addresses appear than `assets.mac_flood` allows. Both notify like other
  critical events; neither ever causes an automatic block.
- A **Devices** page and a page per device on the dashboard, and summary
  cards on the main page. Admins can approve or ignore a device and give
  it a label and a note; every change is audited.
- The label or vendor, and the state, of a known device next to its
  address in events and incidents.
- `/api/devices`, `/api/devices/summary`, `/api/devices/<id>` and
  `/api/devices.csv`, and `POST` endpoints for state, label, note and
  approving every unknown device.
- `--list-devices`, `--show-device`, `--approve-device`,
  `--approve-all-devices` and `--export-devices`.
- `--update-oui` downloads the IEEE vendor registry. It is the only part
  that uses the network, and runs only when asked to. No vendor data
  ships with NetSentry.
- A Devices section in PDF reports, and the MAC address and vendor of a
  new device in SIEM output.
- An `assets` section in `config.yaml`. An existing configuration needs no
  change.
- Benchmarks for the inventory: `assets.observe`, `assets.pipeline`,
  `assets.flood` and `assets.memory`.

### Changed

- Packets cost more to process: about 11 µs each for the inventory with
  5,000 active devices, and a few percent more parsing time even with the
  inventory off. See `docs/performance.md`.

### Upgrading

- The database gains six tables when it is first opened; the events table
  is not changed.
- The first 24 hours after the upgrade are the learning period. To leave
  the feature off, set `assets.enabled: false`.

## [3.8.0] - 2026-12-29

### Added

- **Incident correlation**, on by default: events of the same actor are
  grouped into incidents with a stage timeline, a score from 0 to 100 and
  a severity. The actor is the source address, its network for IPv6, the
  MAC address for DHCP, NDP and router advertisement attacks, and the
  target for floods. The incident of a host that was brute forced or
  flooded and then acts itself is linked to the one it was attacked in.
  Correlation reads stored events only, is bounded in memory and in the
  database, and never blocks anything. See `docs/incidents.md` and
  `docs/incidents-design.md`. The stage model is a simplified one, not
  the official MITRE ATT&CK matrix.
- An **Incidents** page and a page per incident on the dashboard, with
  summary cards on the main page. Admins can set an analyst status
  (`new`, `acknowledged`, `resolved`, `false_positive`) and write a note;
  both are audited.
- `/api/incidents`, `/api/incidents/summary`, `/api/incidents/<id>` and
  `/api/incidents/<id>/events`, and `POST` endpoints for status and note.
- `--list-incidents`, `--show-incident`, `--set-incident-status` and
  `--rebuild-incidents`, which recomputes every incident from the stored
  events and keeps the analysts' work.
- An `incident` event on the live stream, an Incidents section in PDF
  reports, and, off by default, incident notifications and SIEM summaries.
- An `incidents` section in `config.yaml`. An existing configuration
  needs no change.
- Plugins can declare a `stage` for each event type.
- Benchmarks for correlation: `incidents.correlate`, `incidents.flood`
  and `incidents.pipeline`.

### Changed

- The details of `SYN_FLOOD` and `ICMP_FLOOD` events end with the address
  the flood was aimed at when it was detected, as `(target 192.0.2.20)`.
- The benchmark workflow runs the quick scale by default, on scheduled
  runs too, and reports a regression as a warning in the job summary. Only
  a real error fails it.

### Fixed

- The benchmarks' network guard refused the netlink socket Scapy opens on
  Linux when it is imported, which failed the scheduled workflow run.
- A sustainable rate that couldn't be confirmed is a note in the benchmark
  result instead of a failed check.
- The benchmark workflow no longer fails when there is no earlier release
  tag to compare with; it measures the current commit only.

### Upgrading

- The database gains four tables when it is first opened; the events table
  is not changed. Only new events are correlated until you run
  `python main.py --rebuild-incidents` once, with NetSentry stopped.

## [3.7.0] - 2026-12-24

### Added

- A performance benchmark suite in `benchmarks/`, run with
  `python -m benchmarks` (`run`, `profile`, `compare`, `list`, `report`).
  It never captures traffic, opens raw sockets, touches the firewall or
  contacts a notification, intelligence or SIEM endpoint: the blocker is
  a stub, outputs go to in-memory sinks or a loopback listener, and
  sockets other than loopback are refused for the whole run. It is a
  development tool: not shipped in the Docker image, not installed, and
  it adds no dependency.
- Deterministic synthetic traffic from a seeded generator with simulated
  time: the profiles `benign_mix`, `scan_heavy`, `flood` (with an IPv6
  /64), `dns_heavy`, `tls_heavy`, `many_hosts`, `ipv6_mix` and
  `spoofed_flood`, a configurable share of attack bursts, and frames
  encoded with `struct` for the parser. `--pcap` also replays a classic
  PCAP file through the parser (read only).
- Benchmarks for Scapy parsing, every detector on its own (IPv6 and the
  ML detector with a tiny model included), the full engine pipeline on
  every traffic profile, the
  highest sustainable single-core packet rate, database inserts and
  dashboard queries at 10k, 100k and 1M stored events, memory
  (`tracemalloc` and peak RSS), packet-to-event latency to `/api/events`
  and the live stream, plugin host overhead with 0, 1 and 5 plugins, SIEM
  throughput to memory and to a loopback TCP listener, SIEM queue
  overflow and live stream fan-out to 1, 10 and 50 clients.
- A bounded-memory check: every detector is fed a flood in which each
  packet comes from a new spoofed source, and fails loudly if any of its
  tables grows past its cap or keeps growing without one.
- Warmup and at least 5 repetitions, the garbage collector off only in
  timed sections, min, median, mean, p95, p99, standard deviation and
  coefficient of variation with a noisy flag, and JSON results with a
  schema version, the raw samples and the machine. `--quick` finishes in
  under a minute; `--full` runs the large counts.
- `python -m benchmarks profile`: cProfile summaries by cumulative and own
  time, with the `.pstats` file.
- `run` also writes the report as text and Markdown beside the result;
  `--parse-packets`, `--insert-events` and `--flood-packets` override the
  scale's counts; each benchmark's duration is logged.
- `python -m benchmarks compare A.json B.json`: median and p95 changes,
  improved, regressed or unchanged within a tolerance widened for noisy
  metrics, and `--fail-on-regression`.
- `make bench-quick`, `bench`, `bench-full`, `bench-profile` and
  `bench-compare`.
- A Benchmarks workflow (`.github/workflows/benchmark.yml`), started by
  hand or weekly, never on pull requests: it runs a base ref and the
  current commit on the same runner and compares them in the job summary.
- [docs/performance.md](docs/performance.md) with the measured results
  and tuning advice, and
  [docs/performance-design.md](docs/performance-design.md) with the
  method.

### Changed

- Checking whether an address is public now remembers the answer for the
  4,096 most recent addresses. On `benign_mix` the full pipeline went from
  31,952 to 38,851 packets/s (+21.6%), on `many_hosts` from 25,086 to
  28,820 (+14.9%); a flood of always-new sources is 2.5% slower (cache
  misses). Apple M4, CPython 3.13.18.
- Parsing address text now remembers the 4,096 most recent addresses.
  After the change above, `benign_mix` went from 38,658 to 50,439
  packets/s (+30.5%), `many_hosts` from 29,417 to 35,901 (+22.0%) and
  `flood` from 22,052 to 30,327 (+37.5%). Same machine.
- Both caches are bounded, and their answers are tested against the
  uncached code, including every detector's events on recorded traffic.

### Fixed

- The ARP spoofing detector kept every source address it had ever seen,
  and its alert cooldowns, without limit, so a flood of ARP replies from
  random addresses grew its memory for as long as it lasted. Both tables
  are now capped at 10,000 addresses, the least recently active forgotten
  first, like the other detectors. Alerts are unchanged until more than
  10,000 different addresses are seen.
- The TLS anomaly detector's alert cooldowns grew the same way under
  alerts from many spoofed sources; they are now capped at 10,000 sources
  in the same way.

## [3.6.0] - 2026-12-20

### Added

- A plugin system for custom detectors, off by default. A plugin is a
  Python file or package in `plugins.directory` that subclasses
  `BasePlugin` from `src/plugins/api.py`, receives every packet as an
  immutable `PacketView` (headers and parsed fields only, built once per
  packet and shared) and returns `PluginEvent`s. Its events are stored as
  `plugin_<name>_<type>` and appear on the dashboard, charts, live stream,
  reports and SIEM output with the type's label and a palette colour.
- The new `plugins` section of `config.yaml`: `enabled`, `directory`,
  `require_hash`, `max_events_per_second`, `default_cooldown_seconds` and a
  `load` list. Each entry has its own `config` mapping, a `sha256` pin,
  the `treat_as_critical` and `allow_auto_block` opt-ins and circuit
  breaker limits. Invalid entries are skipped with a clear error and unsafe
  values are clamped.
- Loading checks: plugin names, paths that stay inside the plugin
  directory with no symlinks, size limits, and on POSIX systems ownership
  and group/world-write checks. SHA-256 pins are compared in constant time,
  and the verified bytes are what gets imported, under a unique module name,
  without touching `sys.path`.
- Event validation and sanitizing: declared types only, `ipaddress`
  parsing, control characters removed, details capped at 500 characters,
  off-scale severities replaced by the declared default.
- Runtime guards per plugin: exceptions isolated and logged with rate
  limits, a time budget over windows of 1,000 calls, a circuit breaker on
  errors, at most 100 events per call, a rate limit, cooldowns keyed per
  plugin, type and source, and the whitelist.
- A per-plugin state store in `data/plugins/<name>/state.json`, capped at
  256 KiB and written atomically after `teardown()`.
- `GET /api/plugins` (read-only status, no paths or settings) and a
  **Plugins** panel on the dashboard, with an admin-only, CSRF-protected,
  audit-logged action to disable a running plugin for the current run.
- `--list-plugins`, `--plugins-hash NAME`, `--check-plugins` and
  `--new-plugin NAME`.
- `src/plugin_testing.py` with `make_packet()` and `run_plugin()` for
  testing plugins without Scapy or real traffic.
- Two tested example plugins in `examples/plugins/`: `telnet_watch`
  (configurable ports) and `rare_port_watch` (an allowlist, and seen
  pairs kept in its state file with a size cap).
- `docs/plugin-design.md` (threat model, loading, event flow, isolation,
  limitations) and `docs/plugins.md` (writing, testing and debugging
  plugins), a README "Plugins" section, and Docker notes for mounting
  plugins read-only.

### Changed

- Plugin events are not critical unless their `load` entry sets
  `treat_as_critical: true`: only then do they get notifications, PCAP
  export, threat intelligence lookups and their own severity in SIEM
  output. They reach automatic blocking only with `allow_auto_block: true`,
  and the never-block rules still apply.
- `Event` carries an optional in-memory severity. It is used by
  notifications, SIEM output and auto-block for critical plugin events and
  is not stored in the database.
- `plugins/` (except its README) and `data/plugins/` are ignored by git
  and left out of Docker builds, so local plugins are never committed or
  baked into the image.

### Known limitations

- A plugin call that never returns cannot be interrupted; the time budget
  catches slowness, not hangs.
- On Windows the ownership and permission checks are skipped.
- `on_tick` is driven by packet arrival and pauses while no packets
  arrive.
- The desktop app does not load plugins.

## [3.5.0] - 2026-12-16

### Added

- A live event stream for the dashboard: `GET /api/stream` sends new events
  as Server-Sent Events within about a poll interval (1 second by default)
  of detection. It reads the `events` table with the event id as its
  cursor, so it also works with `--web-only` next to a separate capture
  process. No new dependencies.
- A **Live** panel on the dashboard: newest events on top, at most 200
  rows, pause and resume with a count of new events, type and severity
  filters, a clear-view button and a connection status with the time of the
  last event. The summary cards update live and the charts refresh at most
  once every five seconds.
- `Last-Event-ID` resume without gaps or duplicates, a replay of the newest
  events on connect, and a resync when the database is reset.
- Burst handling: each client gets at most `max_events_per_second` events
  per second and a summary of the rest by type; a client that falls behind
  loses its oldest queued entries and gets one notice.
- `GET /api/stream/status`: whether the stream is on, open stream counts,
  limits, poller state and whether the database uses WAL mode.
- The new `live_stream` section of `config.yaml` (poll interval, heartbeat,
  connection limits, queue size, rate limit, batch size, replay size and
  session recheck interval). Unsafe values are clamped with a warning.
- `docs/live-stream-design.md`, the design of the stream, and reverse
  proxy notes in the README and `docker-compose.yml`.

### Changed

- While the stream is healthy, the dashboard no longer re-fetches the
  events table and stats on every `web.refresh_interval`; blocked IPs and
  SIEM status still refresh on it. It falls back to the old polling when
  the stream fails three times in a row and tries the stream again every
  two minutes. A tab hidden for a minute closes its stream and resumes it
  when shown again.
- Every entry point starts the web server with `threaded=True` explicitly,
  since each open stream holds a request thread.
- Open streams are limited per server (`max_clients`), per user and per
  client address; a refused stream gets `429` with `Retry-After`.
- With dashboard authentication, open streams re-check their session and
  end with an `auth` frame when it expires, goes idle, is signed out, or the
  account is disabled or deleted. The stream request itself doesn't count
  as session activity.
- The desktop app passes its `live_stream` settings to the dashboard and
  ends open streams before closing the database.

## [3.4.0] - 2026-12-11

### Added

- IPv6 support across capture, detection, enrichment, blocking and output,
  configured in the new `ipv6` section of `config.yaml`. The default capture
  filter is now `ip or ip6 or arp`; `ipv6.enabled: false` restores the
  IPv4-only filter.
- IPv6 parsing in the sniffer: extension header chains (bounded to 8
  headers and 1024 bytes), fragments, hop limit, flow label, ICMPv6,
  Neighbor Discovery, Router Advertisements and DHCPv6.
- IPv6 prefix aggregation (`ipv6.aggregate_prefix_length`, default /64) for
  port scan, SYN flood, traffic anomaly, brute force, ICMP, DNS query rate
  and ML anomaly detection; events name the prefix and its most active
  address.
- ICMPv6 echo requests count for ping sweep and ICMP flood detection.
- Three new detectors with critical, `high` event types: `NDP_SPOOF`
  (Neighbor Discovery spoofing), `ROGUE_RA` and `RA_FLOOD` (rogue and
  flooded Router Advertisements) and `ROGUE_DHCPV6_SERVER`. They only see
  attacks on the local segment.
- `ipv6.block_prefix` to auto-block a source's aggregation prefix (only /48
  or longer) instead of the single address.
- `src/addresses.py`, one shared helper for address parsing, canonical
  form, classification, private checks, prefixes and network matching.
- `docs/ipv6-audit.md`, the audit of every place the code assumed IPv4.

### Changed

- Whitelists and detector ignore lists accept IPv4 and IPv6 entries mixed,
  and an entry only matches its own family.
- Automatic blocking applies the manual blocks' never-block rules to IPv6
  sources and prefixes: loopback, unspecified, multicast, link-local, unique
  local and other non-public addresses, this machine's own addresses and
  gateway, and whitelisted addresses are never blocked.
- Event source addresses are stored and queried in canonical form.
- PCAP export file names write IPv6 colons as dashes, so they are valid on
  Windows.
- The dashboard and the Blocked IPs page wrap long addresses and show the
  full value on hover; the new event types have their own colors.
- CI no longer runs the tests on macOS. GitHub's macOS runners are often
  short of capacity, and jobs that waited too long for one were cancelled
  and marked commits as failed. The macOS tests now run in their own
  workflow (`macos.yml`), started by hand from the Actions tab.
- Port scan, SYN flood, DNS tunnel and ML anomaly detection now cap the
  sources they track (10,000, least recently active dropped first), like
  the other detectors already did.

### Fixed

- GeoIP and threat intel lookups use the canonical address form, and the
  VirusTotal lookup URL-encodes the address.

## [3.3.0] - 2026-12-09

### Added

- GitHub Actions CI: ruff, mypy, the test suite on Python 3.10 to 3.14
  on Linux and on 3.10 and 3.14 on Windows and macOS, coverage with a 91%
  threshold, pip-audit, bandit, a version consistency check, actionlint,
  the Docker image build with a dashboard smoke test, hadolint, and
  `docker compose config` validation.
- CodeQL code scanning.
- A release workflow for version tags: it checks the tag against the
  project version, runs the tests, packages source archives, publishes the
  Docker image to GHCR with semver tags, an SBOM and a build provenance
  attestation, and attaches the files to the GitHub release (creating a
  draft if there is none).
- Weekly grouped Dependabot updates for pip, GitHub Actions and Docker.
- Development tooling: EditorConfig, ruff, mypy, coverage and bandit
  settings in `pyproject.toml`, a pre-commit configuration, a Makefile with
  the same checks CI runs, and `scripts/check_version.py`.
- Issue forms, a pull request template, CODEOWNERS, a security policy and
  this changelog.
- Failing tests are reported as annotations on GitHub Actions runs.

### Changed

- `requirements-dev.txt` adds pinned versions of ruff, mypy, bandit,
  pip-audit, pre-commit and type stubs. pre-commit is installed on
  Python 3.11 and newer only, since it no longer supports 3.10.
- The test suite passes on Linux and macOS as well as Windows: the
  blocking tests no longer depend on the host's firewall support, and the
  test syslog collector stops listening when it's stopped on Linux too.
- Lint and type-checking clean-ups across the code base, with no change in
  behavior.

### Security

- The dashboard's self-signed TLS key and certificate are no longer
  tracked in git or copied into the Docker image; every install generates
  its own on first start.
- Discord webhook URLs must start with `https://`.
- The JA3 fingerprint's MD5 hash is marked as not used for security.

## [3.2.0] - 2026-11-30

### Added

- Slack (Block Kit, incoming webhook) and Microsoft Teams (Adaptive Card,
  Teams Workflows webhook) notification channels, each with its own
  `min_severity`, an optional mention and an optional dashboard link.
- Webhook URL checks at startup (https only, the expected hosts, no
  credentials, no internal or metadata addresses, `allow_custom_host`) and
  URL masking in logs and command output.
- Neutralization of mentions, links and markup in untrusted event text
  before it reaches Slack or Teams.
- Bounded retries honoring `Retry-After` on HTTP 429 and 5xx; webhook
  configuration errors are logged once.
- `NETSENTRY_SLACK_WEBHOOK_URL` and `NETSENTRY_TEAMS_WEBHOOK_URL`
  environment variables, passed through by `docker-compose.yml`.
- `--notify-test` sends a test message to every enabled channel.

### Changed

- The Discord, Telegram and email channels report whether a send worked.

## [3.1.0] - 2026-11-26

### Added

- SIEM and syslog forwarding of every detected event as RFC 5424 syslog,
  CEF or JSON (NDJSON, optionally with Elastic Common Schema names), over
  UDP, TCP with octet counting, TLS (including mutual TLS) or a rotating
  file for log shippers.
- A bounded queue and background sender per destination, with backoff.
- `--siem-test`, a SIEM status panel on the dashboard and
  `GET /api/siem/status`.
- A structured GeoIP lookup for forwarded events.

## [3.0.0] - 2026-11-22

### Added

- Blocked IP management: a Blocked IPs dashboard page to block, unblock
  (also in bulk) and change the duration of blocks, with block history and
  an audit log.
- `--block`, `--unblock`, `--list-blocks` and `--audit-log` commands.
- Rules for addresses that can never be blocked, such as private ranges,
  this machine, the default gateway and whitelisted IPs.
- The `block_management` configuration section.

### Changed

- Automatic and manual blocking share the firewall commands; IPv6 targets
  use ip6tables on Linux, lifted blocks go to the history, and dry-run
  blocks never touch the firewall.
- Old audit log and block history entries are pruned at startup.

## [2.9.0] - 2026-11-16

### Added

- Dashboard authentication: user accounts with admin and viewer roles,
  login sessions with signed cookies, CSRF protection, a login attempt
  limiter, and a lock until the first admin is created.
- An admin user management page and the `--create-user`,
  `--set-password`, `--list-users`, `--set-role`, `--disable-user`,
  `--enable-user` and `--delete-user` commands.
- Startup warnings when the dashboard is exposed insecurely.

### Changed

- The desktop app runs its own dashboard with authentication disabled.

## [2.8.0] - 2026-11-12

### Added

- PDF reports, on demand (`--report`, `--from`, `--to`, `--report-output`
  and the dashboard's Download report button) and scheduled daily or
  weekly with rotation of old reports.

## [2.7.0] - 2026-11-05

### Added

- GeoIP enrichment of event details.

## [2.6.1] - 2026-11-05

### Changed

- Beaconing command-and-control destinations are looked up with threat
  intelligence too.

## [2.6.0] - 2026-11-05

### Added

- Data exfiltration detection.

## [2.5.0] - 2026-11-01

### Added

- Beaconing (C2 callback) detection.

## [2.4.1] - 2026-10-27

### Fixed

- Pylance Scapy import resolution and packet type errors.

## [2.4.0] - 2026-10-26

### Added

- DHCP starvation and rogue DHCP server detection.

## [2.3.0] - 2026-10-20

### Added

- ICMP flood and ping sweep detection.

## [2.2.0] - 2026-10-16

### Added

- Brute-force login attempt detection.

## [2.1.0] - 2026-10-08

### Added

- Docker and Docker Compose support.

## [2.0.0] - 2026-10-03

### Added

- Chart.js dashboard charts: a traffic timeline and the attack
  distribution.

### Fixed

- The `in_memory_db` test fixture's return type annotation.

## [1.9.0] - 2026-09-25

### Added

- AbuseIPDB and VirusTotal threat intelligence lookups.

## [1.8.0] - 2026-09-21

### Added

- ML-based anomaly detection with Isolation Forest or Random Forest.

## [1.7.0] - 2026-09-17

### Added

- Capturing on several interfaces at once.

## [1.6.0] - 2026-09-13

### Added

- TLS/HTTPS anomaly detection with JA3 fingerprinting.

## [1.5.0] - 2026-09-09

### Added

- DNS tunneling detection.

## [1.4.0] - 2026-09-04

### Added

- Automatic IP blocking through firewall rules.

## [1.3.0] - 2026-08-31

### Added

- PCAP export of suspicious traffic.
- Discord, Telegram and email notifications. (Their commit message says
  v1.2.0, but they were first tagged in 1.3.0.)

## [1.2.0] - 2026-08-21

### Changed

- The README footer style, and the copyright holder in the license.

## [1.1.0] - 2026-08-19

### Added

- An IP whitelist.
- A banner image in the README.

## [1.0.0] - 2026-08-17

### Added

- The first release: packet capture, the detection engine with port scan,
  ARP spoofing, SYN flood and traffic anomaly detectors, SQLite event
  storage, the web dashboard, and a native desktop app launcher.

[Unreleased]: https://github.com/Deipedra34/NetSentry/compare/v3.9.0...HEAD
[3.9.0]: https://github.com/Deipedra34/NetSentry/compare/v3.8.0...v3.9.0
[3.8.0]: https://github.com/Deipedra34/NetSentry/compare/v3.7.0...v3.8.0
[3.7.0]: https://github.com/Deipedra34/NetSentry/compare/v3.6.0...v3.7.0
[3.6.0]: https://github.com/Deipedra34/NetSentry/compare/v3.5.0...v3.6.0
[3.5.0]: https://github.com/Deipedra34/NetSentry/compare/v3.4.0...v3.5.0
[3.4.0]: https://github.com/Deipedra34/NetSentry/compare/v3.3.0...v3.4.0
[3.3.0]: https://github.com/Deipedra34/NetSentry/compare/v3.2.0...v3.3.0
[3.2.0]: https://github.com/Deipedra34/NetSentry/compare/v3.1.0...v3.2.0
[3.1.0]: https://github.com/Deipedra34/NetSentry/compare/v3.0.0...v3.1.0
[3.0.0]: https://github.com/Deipedra34/NetSentry/compare/v2.9.0...v3.0.0
[2.9.0]: https://github.com/Deipedra34/NetSentry/compare/v2.8.0...v2.9.0
[2.8.0]: https://github.com/Deipedra34/NetSentry/compare/v2.7.0...v2.8.0
[2.7.0]: https://github.com/Deipedra34/NetSentry/compare/v2.6.1...v2.7.0
[2.6.1]: https://github.com/Deipedra34/NetSentry/compare/v2.6.0...v2.6.1
[2.6.0]: https://github.com/Deipedra34/NetSentry/compare/v2.5.0...v2.6.0
[2.5.0]: https://github.com/Deipedra34/NetSentry/compare/v2.4.1...v2.5.0
[2.4.1]: https://github.com/Deipedra34/NetSentry/compare/v2.4.0...v2.4.1
[2.4.0]: https://github.com/Deipedra34/NetSentry/compare/v2.3.0...v2.4.0
[2.3.0]: https://github.com/Deipedra34/NetSentry/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/Deipedra34/NetSentry/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/Deipedra34/NetSentry/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/Deipedra34/NetSentry/compare/v1.9.0...v2.0.0
[1.9.0]: https://github.com/Deipedra34/NetSentry/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/Deipedra34/NetSentry/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/Deipedra34/NetSentry/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/Deipedra34/NetSentry/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/Deipedra34/NetSentry/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/Deipedra34/NetSentry/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/Deipedra34/NetSentry/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/Deipedra34/NetSentry/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/Deipedra34/NetSentry/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/Deipedra34/NetSentry/releases/tag/v1.0.0
