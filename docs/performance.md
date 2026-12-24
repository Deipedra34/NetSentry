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
