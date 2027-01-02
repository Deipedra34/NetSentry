# Performance

What NetSentry's packet path costs, measured with the benchmark suite in
`benchmarks/` (`python -m benchmarks`). How it measures, and why, is in
[performance-design.md](performance-design.md).

## The machine and the run

| | |
|---|---|
| Machine | Apple M4, 10 cores (4 performance, 6 efficiency), 16 GB memory |
| OS | macOS 27.3, arm64 |
| Python | CPython 3.13.18 |
| Scale | `--full`: 200,000 packets per profile, 50,000 hosts, 50,000 parsed frames, databases of 10k, 100k and 1M events, a 3,000,000-packet spoofed flood |
| Seed | 20261224 (the default) |
| Repetitions | 5 timed after 1 warmup, garbage collector off in timed sections |
| Date | 2026-12-24 |
| Commits | `6509815` for the main run; `25e301e` for the pipeline per profile, the sustainable rate and the bounded-memory check, which changed after it |

The machine was plugged in and otherwise idle. Every table shows the
median of the repetitions; the result files also keep p95, p99, the
standard deviation and every raw sample.

## Headline

| What | Result |
|---|---|
| Full pipeline, `benign_mix`, one core | 33,634 packets/s (28.9 µs CPU per packet) |
| Highest sustainable rate, `benign_mix`, one core | 48,000 packets/s (on 20,000-packet runs; see below) |
| Scapy parsing of raw frames, `benign_mix` | 6,846 packets/s (146 µs per packet) |
| Database insert, one commit per event, file | 2,100 events/s |
| Dashboard event list with 1,000,000 stored events | 0.8 ms |
| Packet to event in `/api/events` (median) | 0.83 ms, plus the dashboard's refresh interval |
| Memory under a 3,000,000-packet spoofed flood | every detector table at or below its 10,000-entry cap |

The parser, not detection, is the limit: Scapy needs about five times
longer per packet than the whole detection pipeline.

## Parsing

Raw Ethernet frames through `decode_frame()` (Scapy) and `parse_packet()`,
50,000 frames per profile, already in memory.

| Profile | Packets/s | µs/packet | p95 µs | CV |
|---|---:|---:|---:|---:|
| `benign_mix` | 6,846 | 146.1 | 148.1 | 0.8% |
| `ipv6_mix` | 6,611 | 151.3 | 156.7 | 2.0% |
| `dns_heavy` | 4,897 | 204.2 | 204.4 | 0.2% |
| `tls_heavy` | 7,354 | 136.0 | 142.9 | 2.8% |

- DNS is the slowest: Scapy builds a full object tree for every
  question and record.
- This is about five times the cost of everything that happens after
  parsing (see the pipeline below). On a busy link, parsing is where a
  NetSentry sensor runs out of time first.

## Detectors on their own

Each detector alone, fresh for every repetition, on the profiles that
exercise it. µs per packet over all packets of the profile, including
the ones the detector ignores. The ML detector uses a tiny Isolation
Forest (25 trees) trained on synthetic traffic; a real model's cost
depends on its size.

| Detector | Profile | µs/packet | p95 µs | Events | CV |
|---|---|---:|---:|---:|---:|
| `port_scan` | `benign_mix` | 4.75 | 4.77 | 1,043 | 1.6% |
| `port_scan` | `scan_heavy` | 14.4 | 15.1 | 749 | 2.3% |
| `port_scan` | `flood` | 8.44 | 8.47 | 28 | 0.5% |
| `port_scan` | `many_hosts` | 6.13 | 6.20 | 19 | 0.9% |
| `dos` | `benign_mix` | 0.37 | 0.40 | 0 | 4.9% |
| `dos` | `flood` | 8.14 | 8.23 | 4 | 1.1% |
| `dos` | `many_hosts` | 0.37 | 0.41 | 0 | 5.3% |
| `traffic_anomaly` | `benign_mix` | 1.45 | 1.47 | 0 | 1.4% |
| `traffic_anomaly` | `flood` | 6.31 | 6.45 | 0 | 1.2% |
| `traffic_anomaly` | `many_hosts` | 1.50 | 1.50 | 0 | 0.7% |
| `icmp` | `benign_mix` | 0.39 | 0.43 | 0 | 5.0% |
| `icmp` | `flood` | 3.14 | 3.17 | 0 | 0.9% |
| `brute_force` | `benign_mix` | 0.35 | 0.36 | 15 | 3.4% |
| `brute_force` | `scan_heavy` | 0.40 | 0.44 | 12 | 6.3% |
| `brute_force` | `flood` | 0.40 | 0.49 | 12 | 12.6% (noisy) |
| `arp_spoof` | `benign_mix` | 0.28 | 0.34 | 0 | 11.4% (noisy) |
| `arp_spoof` | `many_hosts` | 0.27 | 0.27 | 143 | 1.3% |
| `dns_tunnel` | `benign_mix` | 1.33 | 1.35 | 199 | 2.2% |
| `dns_tunnel` | `dns_heavy` | 10.9 | 10.9 | 55,220 | 0.9% |
| `tls_anomaly` | `benign_mix` | 0.34 | 0.43 | 0 | 14.9% (noisy) |
| `tls_anomaly` | `tls_heavy` | 0.55 | 0.70 | 1,917 | 14.2% (noisy) |
| `ml_anomaly` | `benign_mix` | 16.3 | 16.7 | 0 | 1.6% |
| `ml_anomaly` | `many_hosts` | 6.29 | 6.49 | 0 | 2.0% |
| `dhcp` | `benign_mix` | 0.29 | 0.32 | 0 | 6.1% |
| `beaconing` | `benign_mix` | 1.87 | 1.91 | 0 | 1.7% |
| `beaconing` | `many_hosts` | 2.12 | 2.16 | 0 | 1.9% |
| `exfiltration` | `benign_mix` | 10.2 | 10.5 | 0 | 2.7% |
| `exfiltration` | `many_hosts` | 10.7 | 11.2 | 0 | 2.5% |
| `ndp_spoofing` | `ipv6_mix` | 2.20 | 2.33 | 0 | 3.5% |
| `ndp_spoofing` | `benign_mix` | 0.27 | 0.29 | 0 | 3.6% |
| `rogue_ra` | `ipv6_mix` | 0.30 | 0.31 | 2 | 1.1% |
| `rogue_ra` | `benign_mix` | 0.24 | 0.25 | 0 | 4.2% |
| `rogue_dhcpv6` | `ipv6_mix` | 0.45 | 0.52 | 0 | 8.2% |
| `rogue_dhcpv6` | `benign_mix` | 0.36 | 0.42 | 0 | 7.8% |

- The noisy rows are the cheapest detectors (well under 1 µs), where a
  few hundred nanoseconds of scheduling make a large relative spread.
- `ml_anomaly` (when a model is configured), `exfiltration` and
  `port_scan` cost the most per packet. `dns_tunnel` is cheap except on
  DNS-heavy traffic, where it scores every query name.
- Event counts are for the detector alone; in the pipeline, whitelists
  and cooldowns decide what is stored.

## The full pipeline

`DetectionEngine.handle_packet()` with every default detector, a real
SQLite file and SIEM forwarding to in-memory transports, one core,
200,000 packets per profile. The auto-blocker is a stub; notifications,
threat intelligence, GeoIP, PCAP export and reports are off, as they are
by default.

| Profile | Packets/s | p95 | CPU µs/packet | Events stored | CV |
|---|---:|---:|---:|---:|---:|
| `benign_mix` | 33,634 | 34,484 | 28.9 | 1,257 | 3.6% |
| `many_hosts` | 36,414 | 36,471 | 27.3 | 343 | 6.6% |
| `scan_heavy` | 31,732 | 31,801 | 31.1 | 891 | 0.4% |
| `tls_heavy` | 31,641 | 32,641 | 30.1 | 2,987 | 2.8% |
| `flood` | 22,341 | 22,633 | 44.6 | 77 | 3.6% |
| `ipv6_mix` | 9,986 | 10,014 | 99.8 | 217 | 0.3% |
| `dns_heavy` | 5,376 | 5,637 | 155.8 | 55,253 | 2.6% |

- `dns_heavy` is slow because it stores events: 55,253 of them, each
  its own database commit of about 0.5 ms, which is most of its time.
- `ipv6_mix` costs three times as much per packet as `benign_mix` with
  few events. That was not profiled for this release; it is the first
  place to look next.
- `flood` is slower than normal traffic because every spoofed source
  creates new entries in several detectors' tables.

### Sustainable rate on one core

The highest simulated packet rate at which processing used at most 90%
of the simulated time in every repetition (method in
[performance-design.md](performance-design.md#sustainable-packets-per-second)):
**48,000 packets/s on `benign_mix`**, at a utilization of 0.886.

It is higher than the 33,634 packets/s above because the search runs
20,000 packets at a time, and detector tables are still small that
early; the 200,000-packet figure includes their growth. For sizing a
sensor, use the lower figure, and the parser's cost on top (above): one
core that also has to parse every frame with Scapy handles roughly 5,000
to 6,000 packets/s in total.

## Database

**Inserts** through `Database.log_event()`, 20,000 events. NetSentry
commits every event on its own, so a stored event is durable at once;
there is no batched write path to compare.

| Storage | Events/s | CV |
|---|---:|---:|
| File (default journal, internal SSD) | 2,100 | 0.3% |
| In memory (`:memory:`) | 109,481 | 0.9% |

The commit, not the insert, is the cost: about 0.5 ms per event on file.
That bounds how many events per second a sensor can store, not how
many packets it can inspect: at the defaults, cooldowns keep events far
below this.

**Dashboard queries**, through the Flask test client like the dashboard
calls them (`top_sources_7d` calls the database directly), ms per call:

| Query | 10k events | 100k events | 1M events |
|---|---:|---:|---:|
| `/api/events?limit=100` | 0.66 | 0.68 | 0.80 |
| `/api/stats` | 2.4 | 37.9 | 449 |
| `/api/stats/timeline?range=24h` | 2.3 | 36.6 | 493 |
| `/api/stats/timeline?range=7d` | 14.0 | 262 | 3,666 |
| `/api/stats/distribution?range=24h` | 0.83 | 23.5 | 325 |
| top sources over 7 days | 6.5 | 178 | 2,579 |

- The event list stays under a millisecond at any size: it reads the
  newest rows by index.
- The counts and timelines grow with the table, roughly linearly. With
  a million stored events, the 7-day timeline takes 3.7 s and the top
  sources 2.6 s, which the dashboard feels on every refresh.
- The 1M rows are spread over 7 days, so the 24-hour queries cover about
  a seventh of them.

## Memory

**Python allocations** (`tracemalloc`) after 20,000 packets, with the
garbage collector on, as in production:

| What | Retained |
|---|---:|
| Full pipeline, `benign_mix` | 25.0 MB (peak 25.3 MB) |
| `exfiltration`, `many_hosts` | 9.0 MB |
| `port_scan`, `many_hosts` | 2.7 MB |
| `dns_tunnel`, `many_hosts` | 2.2 MB |
| `beaconing`, `many_hosts` | 1.9 MB |
| `dos`, `many_hosts` | 0.8 MB |
| `icmp`, `many_hosts` | 0.4 MB |
| every other detector | under 0.1 MB |

The whole benchmark process peaked at 2.4 GB resident (macOS
`ru_maxrss`), almost all of it the benchmark's own data: the
pre-generated 3,000,000-packet flood and the 1,000,000-row database.
It says nothing about a running sensor; the figures above do.

**Bounded memory under a spoofed flood.** Every detector was fed
3,000,000 packets in which each packet comes from a new random source,
and the size of each of its tables was sampled at 100 points:

| Detector | Largest table | Peak entries | Cap |
|---|---|---:|---:|
| `PORT_SCAN` | `_ports_by_ip` | 10,000 | 10,000 |
| `ARP_SPOOF` | `_bindings` | 10,000 | 10,000 |
| `SYN_FLOOD` | `_syn_times` | 10,000 | 10,000 |
| `TRAFFIC_ANOMALY` | `_window_ip_counts` | 17,248 | none (emptied every window) |
| `DNS_TUNNEL` | `_query_times` | 10,000 | 10,000 |
| `TLS_ANOMALY` | `_last_alert` | 10,000 | 10,000 |
| `ML_ANOMALY` | `_windows._windows` | 10,000 | 10,000 |
| `BRUTE_FORCE` | `_attempts` | 10,000 | 10,000 |
| `ICMP` | `_echo_times` | 10,000 | 10,000 |
| `DHCP` | `_clients_by_mac` | 10,000 | 10,000 |
| `BEACONING` | `_tracks` | 10,000 | 10,000 |
| `DATA_EXFILTRATION` | `_hosts` | 10,000 | 10,000 |
| `NDP_SPOOF` | `_bindings` | 10,000 | 10,000 |
| `ROGUE_RA` | `_cooldown._last` | 10,000 | 10,000 |
| `ROGUE_DHCPV6_SERVER` | `_cooldown._last` | 10,000 | 10,000 |

No table grew past its cap, and no table without a cap kept growing.
The two tables that did grow without limit before 3.7.0 (the
ARP spoofing detector's bindings and the TLS anomaly detector's
cooldowns) are now capped; see the CHANGELOG.

## Latency

From the packet entering the engine until its event can be read, one
sample per event (6,285 events over all repetitions):

| Path | Median | p95 |
|---|---:|---:|
| `/api/events` (dashboard list) | 0.83 ms | 1.53 ms |
| Live stream, an open client's queue | 0.88 ms | 1.60 ms |

This is processing time: detection, the database commit and the read.
On top of it come the waits that are configuration, not cost: the
dashboard's refresh interval for the list (5 s by default) and the live
stream's poll interval (`live_stream.poll_interval_ms`, 1 s by default).
The spread (CV about 38%) is the events', not the measurement's: an
event whose packet also updates large detector tables takes longer.

## Plugins

The full pipeline on `benign_mix` with trivial plugins (each
`process_packet` returns `None`):

| Plugins | Packets/s | CPU µs/packet | Plugin host alone, µs/packet |
|---:|---:|---:|---:|
| none | 34,629 | 28.2 | - |
| 1 | 28,396 | 34.6 | 4.06 |
| 5 | 24,963 | 39.3 | 6.90 |

- The first plugin costs the most: every packet is turned into one
  `PacketView` that all plugins share, then each call is timed for its
  budget.
- In the pipeline, 5 plugins cost about 11 µs per packet against 6.9 µs
  for the host measured alone. The difference was not investigated
  further.
- A plugin that takes 2 ms per packet (simulated on the host's clock) is
  disabled after exactly one budget window of 1,000 calls, and one that
  raises on every packet after 11 errors (`max_errors` is 10). The
  engine goes on in both cases.

## SIEM forwarding and the live stream

**SIEM**: events normalized, queued, rendered and delivered, 2,000 per
repetition:

| Destination | Events/s | CV |
|---|---:|---:|
| In memory, JSON | 61,899 | 2.3% |
| In memory, RFC 5424 | 37,193 | 4.2% |
| In memory, CEF | 28,612 | 13.3% (noisy) |
| TCP to a listener on 127.0.0.1, JSON lines | 37,852 | 2.8% |

A burst of 5,000 events into a queue of 1,000 (`siem.queue_size`) with
no sender running kept exactly 1,000 and dropped 4,000, at 10.9 µs per
event: the engine never waits for a slow collector.

**Live stream fan-out**: one poll delivering 900 stored events to every
open client, CPU time per delivered event:

| Clients | µs per delivered event |
|---:|---:|
| 1 | 6.90 |
| 10 | 1.89 |
| 50 | 1.46 |

Each event is read and serialized once per poll and only queued per
client, so more clients cost little more in total.

## Incident correlation (3.8.0)

Measured later than the rest of this document: 2026-12-29, the same
machine but on battery and probably in low power mode, at the default
scale (50,000 packets, 5,000
events, 5 repetitions). Compare these figures with each other, not with
the 200,000-packet tables above.

| What | Result | CV |
|---|---:|---:|
| Stored events correlated, database on file | 1,314 events/s | 0.9% |
| Stored events correlated, in memory | 12,395 events/s | 0.2% |
| Events that each have a new source, 500 open incidents allowed, in memory | 20,270 events/s | 0.9% |
| Full pipeline on `dns_heavy`, correlation off | 14,366 packets/s | 0.6% |
| Full pipeline on `dns_heavy`, correlation on | 7,096 packets/s | 1.3% |

- **It costs per event, not per packet**: about 0.7 ms for each stored
  event here, because every event's incident is a second database commit
  after the event's own. Packets that raise no event cost next to
  nothing.
- **`dns_heavy` is the worst case**, not a typical one: about every tenth
  packet raises an event (4,850 of 50,000), and correlating them halves
  the throughput. On `benign_mix`, where one packet in about 160 raised an
  event above, the same cost per event is about 5 µs per packet.
- After the 5,000 new sources, 501 incidents were open: the 500 allowed
  and one overflow incident.
- If a sensor stores hundreds of events per second and can't keep up, fix
  the detector that raises them first; `incidents.enabled: false` removes
  this cost.

The same run compared the engine pipeline on all seven profiles, the
database inserts, SIEM forwarding and the live stream between 3.7.0 and
this version, with correlation not connected: all 24 metrics were within
5% (tolerance 10%), so nothing else became slower.

## Device inventory (3.9.0)

Measured on 2027-01-02 on the same machine, on battery in low power mode
with other programs open, at the default scale (50,000 packets, 5,000
hosts, 5 repetitions, a simulated rate of 2,000 packets/s). Compare these
figures with each other, not with the 200,000-packet tables above.

| What | Result | CV |
|---|---:|---:|
| Full pipeline on `benign_mix`, inventory off | 45,729 packets/s, 21.3 µs CPU per packet | 1.3% |
| Full pipeline on `benign_mix`, inventory on | 30,776 packets/s, 32.0 µs CPU per packet | 0.6% |
| Inventory alone, `benign_mix`, its database writes included | 9.3 µs CPU per packet | 0.5% |
| Inventory alone, `many_hosts` | 5.7 µs CPU per packet | 0.8% |
| Flood: every packet from a new MAC address, in memory | 76,659 packets/s | 0.7% |
| Memory for 5,000 devices with one address each | 9.1 MB | 1.0% |

- **About 11 µs per packet**, which takes a third off the throughput of
  the detection pipeline. Measured against the whole path it is less:
  parsing a frame took about 150 µs in the same session, so a sensor that
  also parses, as every live one does, loses roughly 6%.
- **This is a large segment.** About 5,000 devices are active at once, and
  everyone that sent something is written at each flush. A profile of the
  inventory alone put about two fifths of its time into those writes and
  most of the rest into taking in packets, with no single hotspot worth a
  change. Fewer devices or a longer `flush_interval_seconds` cost less.
- **Floods stay bounded:** after 50,000 new addresses with room for 12,500
  devices, it kept 12,500 devices and 10,000 refused addresses, its limits.
- `assets.enabled: false` removes the inventory's own cost.

Against 3.8.0, with the inventory not connected, in two pairs of shorter
runs (20,000 packets, 4,000 parsed frames per profile):

| Change of the median | First pair | Second pair |
|---|---:|---:|
| Full pipeline, `benign_mix`, packets/s | -13.3% | -4.4% |
| Parsing, `benign_mix`, packets/s | -3.4% | -3.8% |
| Parsing, `ipv6_mix`, packets/s | -7.9% | -3.5% |
| Parsing, `dns_heavy`, packets/s | -10.0% | -3.6% |
| Parsing, `tls_heavy`, packets/s | -1.9% | -4.6% |

Parsing is a few percent slower, because it reads more fields of each
packet (Ethernet source, VLAN, TTL, TCP options, DHCP options), also
with the inventory off. The pipeline figure is less certain: two runs of
the same code differed by 8% and 19%, more than the second pair's
difference.

## Optimizations in 3.7.0

`python -m benchmarks profile --quick` on the full pipeline showed two
hotspots. Both were fixed in their own commit, with a test that checks
the answers against the old code; the numbers are the pipeline benchmark
at 20,000 packets, 7 repetitions, median packets/s on the same machine.

| Change | `benign_mix` | `many_hosts` | `flood` |
|---|---:|---:|---:|
| Public-address answers cached for the 4,096 most recent addresses | 31,952 to 38,851 (+21.6%) | 25,086 to 28,820 (+14.9%) | 21,923 to 21,381 (-2.5%) |
| Parsed address objects cached for the 4,096 most recent strings | 38,658 to 50,439 (+30.5%) | 29,417 to 35,901 (+22.0%) | 22,052 to 30,327 (+37.5%) |

- About a third of the pipeline's time went to `ipaddress`: turning the
  same address strings into objects again and again, and walking the
  list of special-purpose networks in `is_global` for the same few
  hundred addresses.
- Both caches are bounded LRU caches, so a flood of always-new spoofed
  sources costs a cache miss, never memory. The first cache alone made
  such a flood 2.5% slower; with the second, the flood is faster too.
- The 20,000-packet runs above are shorter than the full scale, so their
  absolute numbers are higher than the tables in this document (see
  "Limits" below).

Looked at and left alone:

- Scapy's dissection is the largest single cost, but it belongs to Scapy;
  replacing it would mean a native or hand-written parser.
- Database inserts are bound by one commit per event, which is what
  makes every stored event durable. Batching commits would change that
  guarantee, so it was not done.
- The detectors' own Python code showed no single hotspot worth a change
  that would keep its behavior identical.

## Tuning advice

- **Run only the detectors you need** (`--detectors` or the config): the
  pipeline's cost is roughly the sum of the detectors' costs above.
  `exfiltration`, `port_scan`, `dns_tunnel` on DNS-heavy links and a
  large ML model are the expensive ones.
- **Keep the ML model small.** Its cost grows with the number of trees.
- **Whitelist busy, trusted sources** (backup servers, monitoring): their
  packets skip detection entirely.
- **Prune old events** if the dashboard feels slow: its counts and
  timelines take time in proportion to the stored events, about 0.5 s per
  query at 1M rows here.
- **Use few plugins, and keep them cheap.** The first plugin costs about
  6 µs per packet before it does anything.
- **Put the database on a fast local disk.** Each stored event is one
  commit.
- **Watch the parser, not the detectors**, when sizing a sensor for a
  busy link: Scapy decoding is the limit (see the capture recipe below).

## Limits of these numbers

- **One machine.** Everything above was measured on one Apple M4 laptop
  under macOS. Linux and Windows were not measured, and neither were
  x86 CPUs, Raspberry Pi-class boards or virtual machines. The CI
  workflow runs on shared Linux runners; use its numbers for comparing
  commits, not as absolute figures.
- **One Python.** CPython 3.13.18 only. NetSentry supports 3.10 to 3.14;
  older versions are generally slower.
- **Synthetic traffic.** The profiles are built to exercise every code
  path at known rates, not to look like any particular network. A real
  network has other mixes, packet sizes and bursts.
- **No capture.** Parsing is measured on frames already in memory. The
  NIC, driver, libpcap or Npcap, kernel buffers and Scapy's capture loop
  are not included, and on a busy link they usually limit throughput
  before detection does. See the recipe below.
- **One core.** NetSentry processes packets on one thread. The figures
  are what that thread can do; other cores stay free for the dashboard,
  the SIEM senders and the operating system.
- **Default settings.** Detector thresholds, windows and caps are the
  defaults from `config.yaml`. Notifications, threat intelligence, GeoIP,
  PCAP export and reports are off, as by default; SIEM forwarding is on
  in the pipeline benchmark, to in-memory transports.
- **Peak RSS** comes from `resource.getrusage`, whose units differ by
  OS; it is the whole benchmark process at its highest, not NetSentry
  alone. `tracemalloc` figures count Python allocations only.
- **Run length.** Longer runs are slower per packet, because detector
  tables fill up: the same pipeline did 50,439 packets/s on 20,000
  packets and 33,634 on 200,000. Compare figures of the same scale.
- **Noise.** Metrics flagged noisy varied by more than 10% between
  repetitions. Latency samples are per event, not per repetition, so
  their spread describes the events, not the measurement.

## Measuring real capture on your own network

The benchmarks never capture. To see what capture adds on your hardware,
measure it yourself, only on a network and machines you own or are
explicitly allowed to test:

1. **Record a sample** of your own traffic, limited in size and time:

   ```bash
   sudo tcpdump -i <interface> -s 0 -c 200000 -w sample.pcap
   ```

   The file contains real addresses and payloads from your network:
   keep it private and delete it when you are done.
2. **Replay it through the parser** (the file is only read; nothing is
   sent or captured):

   ```bash
   python -m benchmarks run --only sniffer.parse --pcap sample.pcap
   ```

   Classic PCAP files with Ethernet frames are accepted; convert pcapng
   with `editcap -F pcap in.pcapng out.pcap`.
3. **Measure live capture** by running NetSentry as usual while you
   generate a known load between two of your own hosts, for example with
   `iperf3 -c <your other host> -b 200M -l 200` for small packets, and
   watch for drops:
   - Linux: `ip -s link show <interface>` (RX dropped) and the "packets
     dropped by kernel" line tcpdump prints when it stops;
   - NetSentry's own log and the dashboard's event rate.

   Raise the load step by step; the rate at which drops start is your
   capture limit. Never point a load generator at hosts you don't own.
