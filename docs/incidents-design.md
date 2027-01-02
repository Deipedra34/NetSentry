# Incident correlation design

This document describes how NetSentry groups related events into
incidents (`src/incidents/`): the data model, the rules, the limits, and
what the feature deliberately does not do. How to use it is in
[incidents.md](incidents.md).

## Goals

- **One story per attacker.** A port scan, then a brute force run, then
  beaconing from the same address are three events but one incident.
- **Deterministic.** The same events in the same order always give the
  same incidents, the same scores and the same links. Every time the
  correlator uses comes from event timestamps, never the wall clock;
  idle close and retention take an injectable clock.
- **Bounded.** Memory and database growth have hard limits, also under a
  flood of spoofed source addresses.
- **Rebuildable.** Incidents are derived data. `--rebuild-incidents`
  recomputes them from the events table with the same code the live
  path uses, keeping the analyst's status and notes.
- **Off the capture path's back.** The correlator runs after an event
  is committed, isolated like every other consumer: an exception is
  logged and never affects capture.

## Non-goals

- Not a SIEM, not a case management tool, not ATT&CK. The stage model
  below is a simplified one made for this tool; it is not the official
  MITRE ATT&CK matrix and claims no coverage of it.
- No machine learning and no cross-sensor correlation: one NetSentry
  instance correlates its own database.
- No automatic response. Incidents never block anything; auto-block
  keeps working on single events as before.

## Stages

Every event type has one stage:

| Stage | Built-in event types |
| --- | --- |
| reconnaissance | PORT_SCAN, PING_SWEEP |
| credential_access | BRUTE_FORCE |
| command_and_control | BEACONING, DNS_TUNNEL, TLS_ANOMALY |
| exfiltration | DATA_EXFILTRATION |
| network_manipulation | ARP_SPOOF, NDP_SPOOF, ROGUE_DHCP_SERVER, DHCP_STARVATION, ROGUE_RA, RA_FLOOD, ROGUE_DHCPV6_SERVER, MAC_FLOODING |
| impact | SYN_FLOOD, ICMP_FLOOD |
| anomaly | TRAFFIC_ANOMALY, ML_ANOMALY, ICMP_OVERSIZED |
| other | NEW_DEVICE, plugin types without a declared stage, unknown types |

The table lives in `src/incidents/stages.py`. A test fails if any type
in the authoritative list (`EVENT_TYPES` in `src/web.py`) has no stage,
so a new detector can't be added without deciding its stage. A plugin
may declare `stage` for each of its event types; an invalid value fails
the plugin's load like any other bad declaration, and a missing one
means `other`. `incidents.stage_overrides` in config.yaml remaps any
type; unknown stage names in it are reported and ignored.

Stages are ordered as listed (reconnaissance first). The order is used
only for pivots, below, where `anomaly` and `other` never count: they
say nothing about how far an attacker got.

## Actor keys

An incident belongs to one actor, identified by a key:

- IPv4 source: the address itself (`ip:192.0.2.7`).
- IPv6 source: the aggregation prefix the detectors already use
  (`ipv6.aggregate_prefix_length`, `net:2001:db8:1::/64`), because one
  host easily uses many addresses inside its prefix.
- Link-layer events (DHCP starvation, NDP spoofing, rogue DHCP, rogue
  RA, RA flood, rogue DHCPv6): the MAC address named in the event when
  there is one (`mac:aa:bb:cc:dd:ee:ff`), because the IP is often
  spoofed or absent for these.
- A new device: its MAC address, for the same reason.
- MAC flooding: the segment it happens on (`segment:eth0`), because the
  MAC addresses are made up.
- SYN and ICMP floods: the victim (`victim:198.51.100.1`), because their
  sources are commonly spoofed and one flood would otherwise open
  thousands of incidents. Without a victim the source's aggregation
  prefix is used.

The MAC and the victim are read from the event's details, because the
events table stores nothing else and a rebuild must find the same key.
That is done only for built-in types, whose text NetSentry writes itself
(floods name their victim as `(target 198.51.100.1)`; events stored
before that was added fall back to the source).

Keys are built from parsed addresses only, apart from the segment, which
is the name of one of this machine's interfaces. Other text that isn't a
valid address never becomes part of a key.

## Correlation

For each committed event, in event-id order:

1. Look up the stage and the actor key.
2. Close every incident that was already idle for `idle_close_seconds`
   at the event's timestamp.
3. Find the actor's incident: the open one, or else the newest closed
   one. If the event is at most `window_seconds` after its `last_seen`
   or before its `first_seen` (events can arrive out of order, e.g. from
   a late plugin on_tick), attach the event, reopening a closed incident.
4. Otherwise open a new incident. An actor has at most one open
   incident, so an older one still open is closed first. An event older
   than the actor's open incident gets its own incident, closed at once.

The window is a gap between events, never counted from the moment an
incident was closed: closing is noticed at different times live and in a
rebuild, and must not change the result.

`first_seen` and `last_seen` are the minimum and maximum event
timestamps, so out-of-order events never move them backwards. An
incident holds at most `max_events_per_incident` links; past that its
count and stages still update but no more link rows are written.

## Pivots

With `link_by_host` on, NetSentry remembers the victims of brute force
runs and floods. When such a victim B raises an event of its own within
`pivot_window_seconds` of being attacked in incident A, and the event's
stage is later than every stage A reached, B's incident is linked to A
as a pivot and A is marked progressed. The incidents stay separate: a
pivot is a link, never a merge, and an incident follows at most one
other.

- Only victims count. A beacon's destination is the attacker's own
  server, not a host that was attacked, so it never makes a pivot.
- A port scan's details name no destination, so a scan alone never leads
  to one.
- No pivot is made through a whitelisted address (shared infrastructure
  such as a DNS server or gateway).

## Bounds

- At most `max_open_incidents` open incidents. When full, new actors go
  to one overflow incident per stage (`overflow:<stage>`), and a warning
  is logged at most once a minute. An overflow incident covers one
  `window_seconds` from its first event and no more, so a long flood
  gives one per window instead of one that never ends. A spoofed flood
  therefore costs a handful of rows, not millions.
- In memory, the correlator keeps only the open incidents' index
  (actor key → incident id, last seen) and the victims of recent events
  for pivots, both capped at `max_open_incidents`.

## Scoring

| Component | Points |
| --- | --- |
| base: highest event severity | low 10, medium 30, high 55, critical 75 |
| stages: each distinct stage beyond the first | +8, at most +24 |
| volume | min(10, 2 × floor(log2(events))) |
| threat intel (cache table only, no lookups) | +10 if the AbuseIPDB confidence is at least 50 or VirusTotal counts at least 3 malicious engines |
| progression | +10 |

The total is capped at 100. Severity: below 25 low, below 50 medium,
below 75 high, else critical. Every component is stored and shown. An
incident's score never goes down; only a rebuild recomputes it from
scratch.

The base uses the event type's level. A plugin may give a single event
another severity, but the events table doesn't store it, so the score
ignores it rather than differ after a rebuild.

## Lifecycle and statuses

Two independent statuses:

- system status, `open` or `closed`: set by the correlator. An incident
  idle for `idle_close_seconds` is closed. `closed_at` is the moment it
  had been idle long enough, however late that was noticed. An event
  that still fits the window (above) reopens it, which only happens when
  `window_seconds` is longer than `idle_close_seconds`.
- analyst status, `new`, `acknowledged`, `resolved` or `false_positive`:
  set only by an admin (dashboard, CLI) and audited in `incident_audit`.

Closed incidents older than `keep_days` are deleted with their links
and audit rows; 0 keeps everything. Events are never deleted by this.

## Storage

Three tables, added with `CREATE TABLE IF NOT EXISTS`, so an existing
database only gains them; the events table is not changed:

- `incidents`: one row per incident, with actor key, stages, counts,
  times, score components, both statuses, note and fingerprint.
- `incident_events`: (incident id, event id, stage).
- `incident_audit`: append-only, the same shape as `block_audit`.

Indexes cover actor key, status, severity and last seen.

## One writer

Two correlators on one database would duplicate incidents, so a lease
row (`incident_lease`) is taken with an expiry and renewed while
running. A second instance finds the lease held, logs it and runs
without a correlator, trying again every tick: it takes over when the
first one stops or its lease expires (2 minutes). It doesn't go back for
the events it saw while waiting. `--web-only` never correlates; it only
reads.

## Rebuild

`--rebuild-incidents` deletes and recomputes all incidents in one
transaction, feeding every stored event through the same correlator
code. It needs the lease, so it refuses to run next to a correlating
instance. Incidents get new ids; analyst status, notes and audit entries
are carried over by fingerprint (actor key plus first event id). When
changed settings give an incident another key or first event, its
analyst state has nowhere to go and is not carried over.

Tests check that the live path and a rebuild give the same incidents.
Two things can still differ: the threat intel points, when the cache
changed since, and incidents of a time when nothing was correlating.

## Text and escaping

Incident titles come from fixed templates with the escaped actor key
and stage names. Event details are never copied into incident text.
Analyst notes are plain text, at most 1000 characters, control
characters stripped; the dashboard renders everything with
`textContent`, and the PDF report escapes it.

## Interfaces

- API (read, any signed-in user): `/api/incidents`,
  `/api/incidents/summary`, `/api/incidents/<id>`,
  `/api/incidents/<id>/events`.
- API (admin, CSRF, audited): status and note changes. Refused when
  auth is off on a network-reachable dashboard, the block management
  rule. Incidents are never deleted through the API.
- Live stream: `incident` messages for opened, updated and closed. The
  stream finds them by a revision number each write raises, because the
  writer may be another process.
- Notifications (off by default): through the existing dispatcher, at
  `min_severity` and above, again on escalation, with a cooldown.
- SIEM (off by default): an `incident` summary event when an incident
  opens, escalates or closes, not for every event that joins it; never
  the note.
- PDF report: an "Incidents" section, without false positives.
- CLI: `--list-incidents`, `--show-incident`, `--rebuild-incidents`,
  `--set-incident-status`.

## Limits

- Correlation is per actor key. An attacker who changes addresses, or
  hides behind NAT with others, is seen as several actors or as one.
- Floods are keyed by victim, so two unrelated floods at one victim are
  one incident.
- The stage model is coarse and ordered; real intrusions don't follow it
  strictly.
- Scores are heuristics for sorting, not probabilities.
