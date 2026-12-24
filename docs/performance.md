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
