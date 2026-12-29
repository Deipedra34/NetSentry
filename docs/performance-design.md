# Performance benchmark design

This document describes how NetSentry's benchmark suite (`benchmarks/`)
works:

- what it measures;
- what it deliberately does not measure;
- the method behind every number;
- the synthetic traffic it uses;
- the known sources of noise.

The measured results are in [performance.md](performance.md).

## Goals

- **Repeatable.** The same seed, profile and counts give the same packet
  sequence, byte for byte, every time. Packets carry simulated
  timestamps, so no benchmark ever sleeps, and a run takes seconds, not
  the hours the simulated traffic would span.
- **Honest.** Every number in a result file comes from a measurement on
  the machine that wrote it, along with that machine's description. The
  file keeps the raw samples and records whether each metric was noisy.
- **Safe.** Benchmarks never capture, send or sniff traffic, and they
  never open raw sockets. They never call the firewall code: the
  auto-blocker is never constructed. They never reach real notification,
  threat intelligence or SIEM endpoints: outputs go to in-memory sinks,
  and the one network benchmark uses a TCP listener bound to `127.0.0.1`.
  They write only to a temporary directory or to the output directory
  given on the command line. The PCAP replay source only reads files.
- **Separate from the product.** The suite is a top-level `benchmarks/`
  package. It is not imported by `src/`, not collected by the normal
  `pytest` run, and not copied into the Docker image. It adds no runtime
  dependency.
- **Useful for decisions.** Per-detector costs, the cost of outputs and
  plugins, and the memory bounds under floods show which settings matter
  on a given machine.

## What is measured

| Area | Metric | Unit |
|---|---|---|
| Sniffer parsing | Raw Ethernet frames (built in memory) through `src/sniffer.py`'s Scapy dissection and `parse_packet()` | packets/s |
| Each detector alone | Time per packet and events produced, on each profile the detector is relevant to | µs/packet, events |
| Full engine pipeline | `DetectionEngine.handle_packet()` with every default-enabled detector, real SQLite writes, and dispatch to SIEM and the live stream through in-memory sinks | packets/s, CPU µs/packet |
| Sustainable rate | The highest simulated packet rate the pipeline keeps up with on one core (see below) | packets/s |
| Database | `Database.log_event()` throughput with the real schema and indexes; dashboard read queries at 10k, 100k and 1M stored events | events/s, ms/query |
| Memory | Peak and retained allocations after N packets (`tracemalloc`), resident set size where the OS reports it, and a bounded-memory check under spoofed-source floods | bytes, entries |
| Latency | From the packet that triggers an event to the event being readable through `/api/events` and through the live stream | ms |
| Plugin host | Pipeline throughput with 0, 1 and 5 trivial plugins, and a deliberately slow plugin being disabled by its time budget | packets/s, calls |
| Output fan-out | SIEM forwarder throughput to an in-memory sink and to a loopback TCP listener, queue overflow under a burst, live stream fan-out to 1, 10 and 50 clients | events/s, CPU µs/delivered event |

### What each metric means

- **packets/s** is the number of packets processed in a timed repetition
  divided by its wall-clock duration (`time.perf_counter_ns`). Higher is
  better.
- **µs/packet** is the same measurement inverted, which makes detectors
  easy to compare. Lower is better.
- **CPU µs/packet** uses `time.process_time_ns` instead of the wall
  clock, so time the process spent waiting is not counted. For a
  single-threaded pipeline the two are close. A large gap means the run
  was descheduled or waited on I/O.
- **events** is how many events a detector or the pipeline produced in
  one repetition. It is the same in every repetition, because the input
  is the same. It shows that the event path was exercised.
- **Retained bytes** is what `tracemalloc` still counts as allocated after
  the run, with the objects under test alive. **Peak bytes** is the
  highest value during the run. Both cover Python allocations only.
- **Resident set size** is the process's peak RSS from
  `resource.getrusage`, where the platform has it. It includes the
  interpreter and every imported library, so only differences between
  runs mean anything.

### Sustainable packets per second

The pipeline benchmark runs a profile at increasing simulated packet
rates: the timestamps are spaced for the rate, and the packets are fed as
fast as the process can take them. For each rate it compares two things:

- the wall-clock time the process needed;
- the simulated time the packets span.

A rate is **sustainable** when the processing time stays within 90% of
the simulated time across every repetition. At that rate a real capture
buffer would not grow. The reported figure is the highest sustainable
rate, found by doubling and then bisecting with one timed run per rate,
then confirmed with every repetition (stepping down by 10% until it
holds).

The figure depends on how long the run is: the detectors' time windows,
cooldowns and baselines only fill up over a few simulated minutes, and a
higher rate packs the same packets into less simulated time. Compare
figures of the same scale only, and quote the `--full` one.

This is a property of this process on this machine: single core, default
configuration, synthetic traffic. It is not a capture rate. Real capture
also depends on:

- the network card and its driver;
- libpcap and the kernel's buffer sizes;
- above all, Scapy's dissection of every frame, which is measured
  separately and is usually far slower than detection.

## What is not measured

- **Live capture and packet loss.** No benchmark captures. Packet loss
  under load depends on the NIC, the driver, libpcap and the kernel. It
  can only be measured with real capture on your own hardware: see
  "Measuring real capture" in [performance.md](performance.md).
- **Encrypted payloads.** NetSentry reads headers and the cleartext TLS
  handshake only. It never decrypts, so traffic content is not part of
  any cost.
- **Multi-process or multi-core scaling.** NetSentry runs its detection
  in one thread, and the suite measures exactly that.
- **The desktop app and the dashboard's rendering.** The latency
  benchmark stops at the JSON API and the stream's frames. It does not
  measure the browser.
- **Real outputs.** Slack, Teams, email, threat intelligence lookups,
  PCAP export and the firewall are never called. Their cost is dominated
  by the remote side, and calling them would break the safety rules
  above.
- **Other machines.** A result describes the machine that produced it.

## Method

### Timing

The runner (`benchmarks/runner.py`) measures every metric the same way:

1. **Setup**, outside the timed section: build fresh detectors, a fresh
   database and fresh outputs, so state never carries from one
   repetition into the next. Generate the packet list once, before
   anything is timed, so the generator is never the bottleneck.
2. **Warmup** repetitions (default 1) run the full body and are thrown
   away. They fill caches, import lazily loaded modules and let the
   interpreter specialize hot code.
3. **Timed repetitions** (default 5, configurable). Before each one:
   - `gc.collect()` runs;
   - the garbage collector is disabled for the timed section only;
   - it is restored right after, to its previous state.

   The section is timed with `time.perf_counter_ns` (and
   `time.process_time_ns` for CPU time). Repetitions run back to back,
   in the same order every time. Nothing alternates between them.
4. **Teardown**, outside the timed section.

### Statistics

For each metric the result keeps:

- every raw sample;
- min, median, mean, p95 and p99 (linear interpolation between the
  closest ranks, the same as Python's `statistics.quantiles` with the
  `inclusive` method);
- the sample standard deviation and the coefficient of variation
  (standard deviation / mean).

A metric is flagged **noisy** when its coefficient of variation is above
the noise threshold (10% by default). With fewer than two samples the
standard deviation is 0 and the metric can't be flagged. The report says
so.

**Outliers** are found with Tukey's fences: samples more than 1.5
interquartile ranges outside the quartiles. They are counted and their
positions recorded, but **never removed**. The statistics always cover
every sample, so a slow repetition shows up instead of being hidden.

### Precision

Result files keep full precision: integers in nanoseconds and floats as
computed. Rounding happens only in the human-readable report, as a plain
text table or a Markdown table.

### Environment

Every result file records:

- the CPU model and logical core count;
- the operating system and its version;
- the Python version and implementation;
- NetSentry's version, its git commit, and whether the working tree had
  uncommitted changes;
- the seed, the profile, the packet and host counts, the scale;
- the date (UTC).

A value that can't be found is recorded as `null`, never guessed.

### Scale

| Scale | Packets | Parsed frames | Distinct hosts | Inserted events | Database sizes | Flood packets | Meant for |
|---|---|---|---|---|---|---|---|
| `--quick` | 5,000 | 500 | 500 | 1,000 | 10k | 150,000 | CI and tests; finishes in under a minute |
| default | 50,000 | 10,000 | 5,000 | 5,000 | 10k, 100k | 1,000,000 | a laptop, a few minutes |
| `--full` | 200,000 | 50,000 | 50,000 | 20,000 | 10k, 100k, 1M | 3,000,000 | careful measurements, much longer |

- **Packets** is the count per profile for the detector, pipeline, memory
  and latency benchmarks.
- **Parsed frames** is the count per profile for the sniffer benchmark.
  Scapy's dissection is two orders of magnitude slower than detection, so
  it uses fewer packets. The count is recorded with every metric.
- **Inserted events** is the count for the database insert benchmark.
  Each insert is its own transaction on a real file, so it is slow per
  event by design.
- The quick flood (150,000 packets over 13 kinds) still gives every
  detector more distinct sources than its 10,000-entry cap.

`--packets` and `--hosts` override the scale's counts.

### Comparing runs

`python -m benchmarks compare A.json B.json` matches metrics by name.
For each one it prints the change of the median and of p95, in percent.
It classifies a change as improved, regressed or unchanged:

- The default tolerance is 10%.
- The tolerance is doubled when either side is noisy, and the output
  says so.
- It refuses to compare runs with a different seed, profile, or packet
  or host count.
- It warns when the environments differ (CPU, OS, Python).
- It exits non-zero only with `--fail-on-regression`, and only for a
  regression beyond the tolerance on a metric that isn't noisy.

CI runs never publish numbers. The benchmark workflow is manual and
weekly, never required, and compares two commits on the same runner one
after the other, so machine differences mostly cancel out. It runs at the
quick scale unless asked otherwise, because the larger ones take too long
on a shared runner. Even then, shared runners are noisy, and their
numbers are not NetSentry's performance: a regression there is a warning
in the job summary, and only a real error fails the job.

## Synthetic traffic

`benchmarks/traffic.py` builds `PacketInfo` objects directly in memory
with a seeded `random.Random`:

- The default seed is fixed (`20261224`) and printed in every result.
- Timestamps are simulated: they start at a fixed epoch and advance by
  exponentially distributed gaps for the profile's simulated packet rate
  (default 2,000 packets/s), so they never decrease.
- `packets` sets how many packets a profile produces. `hosts` sets how
  many distinct internal hosts take part (the many-hosts profile uses it
  for sources).

The profiles approximate commonly described traffic mixes. They are
assumptions written down so they can be checked and changed, not
measurements of any real network:

- TCP carries most packets.
- Sizes are bimodal: full-size 1,514-byte data segments next to 54- to
  66-byte ACKs.
- DNS queries are small UDP packets with mostly short names.
- ICMP and ARP are a few percent.

Tests check that each profile's composition stays within tolerance of
these tables.

### Profiles

**`benign_mix`**, a typical enterprise mix:

| Kind | Share | Size (bytes) |
|---|---|---|
| HTTPS data (TCP 443) | 40% | 50% 1,514, 35% 66, 15% 100–1,000 |
| HTTP data (TCP 80) | 8% | as HTTPS |
| QUIC (UDP 443) | 8% | 60% 1,250–1,350, 40% 80–300 |
| DNS query (UDP 53) | 14% | 70–120 |
| New connection (TCP SYN to 443 or 80) | 5% | 74 |
| TLS ClientHello (TCP 443) | 4% | 517–600 |
| SSH (TCP 22, internal) | 5% | 100–300 |
| SMB (TCP 445, internal) | 5% | 200–1,514 |
| NTP (UDP 123) | 2% | 90 |
| ICMP echo request | 2% | 98 |
| ARP request | 2% | 60 |
| HTTPS over IPv6 (TCP 443) | 5% | as HTTPS |

Internal hosts are `10.x.y.z` addresses, as many as `hosts`. External
servers come from a fixed pool of 256 public addresses. Data packets run
in both directions, so sources are both clients and servers. The
addresses only ever exist in memory.

**`scan_heavy`**: 50% scan packets, 50% `benign_mix`.

- 10 scanners send 60-byte SYNs.
- Each walks the ports upward across a set of internal targets, so each
  scanner is both vertical (many ports per host) and horizontal (many
  hosts).

**`flood`**: spoofed-source floods.

| Kind | Share |
|---|---|
| SYN flood to one target on port 80, random public IPv4 sources | 45% |
| ICMP echo flood to one target, random public IPv4 sources | 25% |
| SYN flood from random addresses inside one public IPv6 /64 (the cheap rotation an attacker gets for free) | 20% |
| `benign_mix` | 10% |

**`spoofed_flood`**: used only by the bounded-memory check.

- Every packet comes from a fresh random source, so each detector sees
  as many distinct keys as there are packets.
- Equal shares of thirteen kinds, one or more per detector: SYN, ICMP and
  IPv6 SYN floods, ARP replies, DNS queries, SSH connection attempts,
  TLS ClientHellos, small periodic flows, large outbound flows, DHCP
  offers, NDP advertisements, router advertisements and DHCPv6 replies.
- The check samples the size of every dict, set, list and deque a
  detector holds at 100 evenly spread points during the flood.
- A container with a cap (the detector's `MAX_*` constant) fails if it
  goes above it.
- A container without a cap fails if its peak in the second half of the
  flood is more than 5% (and more than 100 entries) above its peak in the
  first half. Peaks, not single samples, so a table emptied at the end of
  every time window is not mistaken for one that grows.
- The failure message names the detector, the attribute and both sizes,
  so an unbounded table cannot pass quietly.

**`dns_heavy`**: 85% DNS queries, 15% `benign_mix`.

- Name lengths: 70% short labels (3–12 characters), 20% medium (13–30),
  10% long (31–63 random base32 characters, as tunneling tools use).
- Query types: A 55%, AAAA 30%, HTTPS 5%, TXT 5%, MX 3%, CNAME 2%.

**`tls_heavy`**:

| Kind | Share |
|---|---|
| TLS ClientHello | 35% |
| TLS certificate | 10% |
| TLS application data (TCP 443) | 55% |

- ClientHellos use JA3 fingerprints from a pool of 50. 2% are on the
  benchmark's blocklist.
- Certificates: 5% are self-signed and 3% expired.

**`many_hosts`**: `benign_mix`, but every packet's source is drawn
uniformly from `hosts` distinct addresses. It is meant to push every
per-source table to its cap.

**`ipv6_mix`**:

| Kind | Share |
|---|---|
| HTTPS over IPv6 (TCP 443) | 35% |
| QUIC over IPv6 (UDP 443) | 15% |
| DNS over IPv6 (UDP 53) | 10% |
| ICMPv6 echo request | 5% |
| Neighbor Solicitation / Advertisement | 12% |
| DHCPv6 | 2% |
| Router Advertisement (from the one known router) | 1% |
| IPv4 `benign_mix` | 20% |

### Packets that trigger events

Every profile mixes in a configurable share of attack packets
(`--event-share`, default 0.5%), so the event path (database writes,
dispatch, outputs) is measured too.

- Attacks come in bursts of 20 consecutive packets from one of 20
  attacker addresses, 1 ms apart.
- Each burst is a port scan (20 SYNs to distinct ports of one host), an
  SSH brute-force burst (20 SYNs to port 22), or a burst of long,
  high-entropy DNS queries.
- Those trip the port scan, brute-force and DNS tunneling detectors at
  their default thresholds, subject to their usual cooldowns.

### Raw frames and PCAP replay

The sniffer parsing benchmark needs real frames, so `benchmarks/frames.py`
encodes generated packets as Ethernet frames with `struct`:

- ARP;
- IPv4 and IPv6 with TCP, UDP or ICMP/ICMPv6;
- DNS queries;
- TLS ClientHellos;
- NDP messages.

Kinds it can't encode (DHCP, DHCPv6, TLS certificates) are sent as plain
UDP or TCP of the same size.

`src/sniffer.py` dissects the frames with Scapy (`decode_frame()`), so
it stays the only module that imports Scapy.

`benchmarks/pcap.py` reads classic PCAP files (microsecond and
nanosecond, both byte orders, Ethernet link type) with the standard
library and feeds their frames through the same dissection. It only
reads files. It never opens a socket or an interface.

## Profiling and optimizations

`python -m benchmarks profile` runs the full pipeline under `cProfile`
on a chosen profile. It prints the top functions by cumulative and by own
time, and writes the `.pstats` file and a text summary.

An optimization is only made when the profile points at it, and each
follows the same rules:

- It is its own commit, with the metric, before, after and machine in
  the commit message.
- It changes no observable behavior. A test feeds the same seeded traffic
  through the old logic, kept as a reference implementation in the test,
  and through the new one, and asserts identical events.
- No cap, validation or sanitization is removed. No threads, native
  extensions or dependencies are added.

The outcome, including "nothing worth changing" where that is the
finding, is in [performance.md](performance.md).

## Tests

The benchmark code has its own tests (`tests/test_bench_*.py`). They run
in the default `pytest` run and keep it fast:

- synthetic data only, tiny counts, no sleeping and no timing
  assertions: the runner is tested with a fake clock;
- no socket other than loopback, and the firewall, notification, SIEM
  and intelligence code is mocked to fail if it is reached.

`benchmarks/` is linted (ruff), type-checked (mypy) and scanned (bandit)
like the application. It is left out of the coverage source and its
threshold, like `scripts/`: it is tooling that is never shipped or
installed, and the threshold describes the application code.

## Why an in-house runner

`pytest-benchmark` and similar tools are good, but they add a dependency
and tie benchmarks to pytest collection. The things this suite needs are
small and need tight control:

- disabling the garbage collector only inside the timed section;
- pre-generated input;
- CPU and wall time together;
- a fixed result schema with the environment;
- a comparison with noise-aware tolerance.

They are a few hundred lines of standard library code (`time`, `gc`,
`statistics`, `tracemalloc`, `cProfile`, `platform`). No benchmark
dependency was added.

## Known sources of noise

- **Frequency scaling and thermal throttling.** Laptops change clock
  speed with temperature and power source. Run plugged in, with the
  machine idle, and compare runs from the same session.
- **Other processes.** Anything else using the CPU, including indexing,
  backups and browsers, steals time. CPU time per packet is less
  affected than wall time.
- **Efficiency and performance cores.** On heterogeneous CPUs (Apple
  Silicon, recent Intel) the OS may move the process between core types
  mid-run. The result shows up as a noisy flag.
- **The garbage collector.** It is disabled inside timed sections, so
  collections don't land at random points. The memory benchmarks run
  with it enabled, as in production.
- **SQLite and the file system.** Database writes depend on the disk and
  its cache. The benchmarks use a temporary directory, which on some
  systems is a RAM disk. The result records only what the OS reports.
- **Shared CI runners.** Their CPUs and neighbors change from run to run.
  This is why the benchmark workflow never blocks anything and only
  compares commits within one job.
