# Incidents

NetSentry's detectors raise single events. Incident correlation groups
the events of one attacker into an *incident*: a port scan, the brute
force run that follows it and the beaconing after that show up as one
entry with a timeline and a score, instead of three rows among
thousands.

It is on by default, needs no setup and works on what is already in the
events database. Nothing leaves the machine, and incidents never block
anything: automatic blocking keeps working on single events as before.

How it works inside, and why, is in
[incidents-design.md](incidents-design.md).

## What goes into an incident

Every incident belongs to one *actor*:

| Events | Actor |
|---|---|
| From an IPv4 address | that address |
| From a public IPv6 address | its /64 network (`ipv6.aggregate_prefix_length`), because one host easily uses many addresses in it |
| DHCP, NDP and router advertisement attacks | the MAC address, when the event names one |
| New devices | the MAC address |
| MAC flooding | the network segment it happens on |
| SYN and ICMP floods | the *target*, because a flood's sources are usually spoofed |

An event joins its actor's incident when it is at most `window_seconds`
(15 minutes) away from the incident's other events. Otherwise it opens a
new one. An incident without a new event for `idle_close_seconds`
(30 minutes) is closed.

### Example

| Time | Event | What happens |
|---|---|---|
| 12:00 | port scan from 203.0.113.9 | incident 1 opens |
| 12:05 | brute force from 203.0.113.9 against 192.0.2.20 | joins incident 1, now at two stages |
| 12:20 | beaconing from 192.0.2.20 | incident 2 opens, linked to incident 1: its victim is now acting |
| 12:50 | nothing new for 30 minutes | both have been closed |

### When a victim starts to act

If a host that was brute forced or flooded raises events of a later
stage itself within `pivot_window_seconds` (an hour), its incident is
linked to the one it was attacked in, and that one's score goes up. The
two stay separate incidents. Whitelisted addresses never link incidents:
everyone talks to a DNS server or gateway. `link_by_host: false` turns
the links off.

## Stages

Each event type stands for one step of an attack:

| Stage | Event types |
|---|---|
| Reconnaissance | `PORT_SCAN`, `PING_SWEEP` |
| Credential access | `BRUTE_FORCE` |
| Command and control | `BEACONING`, `DNS_TUNNEL`, `TLS_ANOMALY` |
| Exfiltration | `DATA_EXFILTRATION` |
| Network manipulation | `ARP_SPOOF`, `NDP_SPOOF`, `ROGUE_DHCP_SERVER`, `DHCP_STARVATION`, `ROGUE_RA`, `RA_FLOOD`, `ROGUE_DHCPV6_SERVER`, `MAC_FLOODING` |
| Impact | `SYN_FLOOD`, `ICMP_FLOOD` |
| Anomaly | `TRAFFIC_ANOMALY`, `ML_ANOMALY`, `ICMP_OVERSIZED` |
| Other | `NEW_DEVICE`, plugin events without a declared stage |

This is a simplified model made for NetSentry. It borrows a few familiar
names, but it is **not** the official MITRE ATT&CK matrix, doesn't map to
its technique ids and claims no coverage of it.

Plugins declare a `stage` per event type (see [plugins.md](plugins.md)).
Any type can be moved with `stage_overrides`:

```yaml
incidents:
  stage_overrides:
    TLS_ANOMALY: anomaly
    plugin_telnet_watch_telnet_attempt: credential_access
```

## Score and severity

The score, 0 to 100, sorts incidents by how much they deserve a look. It
is a sum of parts, all shown on the incident's page:

| Part | Points |
|---|---|
| Base: the most severe event type in it | low 10, medium 30, high 55, critical 75 |
| Stages: each different stage after the first | 8, at most 24 |
| Volume: 2 for each doubling of the number of events | at most 10 |
| Threat intel: the source is flagged in the cached AbuseIPDB (confidence 50% or more) or VirusTotal (3 engines or more) results | 10 |
| Progression: a victim of this incident went on to act itself | 10 |

| Score | Severity |
|---|---|
| below 25 | low |
| 25 to 49 | medium |
| 50 to 74 | high |
| 75 and up | critical |

- The score never causes a threat intel lookup; it only reads results
  that [threat intelligence](../README.md#threat-intelligence-lookups)
  has already cached.
- It never goes down as events arrive, so a sorted list doesn't jump
  around. Only a rebuild computes it from scratch.
- It is a rule of thumb, not a probability that something is an attack.

## On the dashboard

- The **Open Incidents** and **High or Critical** cards on the main page
  count open incidents and lead to the list.
- **Incidents** (`/incidents`) lists them with severity, score, stages,
  event count and status. Filter by status, analyst status, severity and
  stage; the filters are in the page's address, so a view can be
  bookmarked.
- An incident's own page shows where its score comes from, a timeline by
  stage, the linked events, the incidents it follows or led to, the
  host's cached threat intel and active block, and the audit log.

### Working through incidents

Besides open and closed, which NetSentry sets itself, each incident has a
status of yours:

| Analyst status | Use it for |
|---|---|
| `new` | not looked at yet (the default) |
| `acknowledged` | someone is on it |
| `resolved` | dealt with |
| `false_positive` | not an attack; left out of PDF reports |

You can also keep a note of up to 1000 characters, as plain text.
Changing either needs the admin role, and each change is written to the
incident's audit log with the user and time (for notes, only that the
note changed, not its text). With dashboard accounts off, changes work
only on a dashboard that listens on localhost, from that machine.
Viewers see everything but can't change it.

An analyst status doesn't stop an incident: new events still join it and
its score still counts.

## Settings

The `incidents` section of `config.yaml`. A value outside its range is
moved to the nearest limit, with a warning at startup.

| Setting | Default | Range | Meaning |
|---|---|---|---|
| `enabled` | `true` | | Off: no correlation, no pages, no API; everything else works as without it. Existing incidents stay in the database. |
| `window_seconds` | 900 | 10 to 86,400 | How far an event may be from its actor's incident and still join it. |
| `idle_close_seconds` | 1800 | 60 to 2,592,000 | An incident without new events for this long is closed. |
| `max_open_incidents` | 5000 | 10 to 100,000 | Past this, new actors share one overflow incident per stage and window. |
| `max_events_per_incident` | 5000 | 10 to 100,000 | Events linked to one incident at most. Later ones are still counted and scored. |
| `link_by_host` | `true` | | Link a victim's own incident to the one it was attacked in. |
| `pivot_window_seconds` | 3600 | 0 to 604,800 | How soon after the attack the victim must act for that. |
| `keep_days` | 365 | 0 to 3650 | Closed incidents are deleted after this many days, with their notes and audit log. 0 keeps them. Events are never deleted by this. |
| `stage_overrides` | `{}` | | Event type to stage, see [Stages](#stages). |
| `siem_summary` | `false` | | See [SIEM](#siem). |
| `notifications.enabled` | `false` | | See [Notifications](#notifications). |
| `notifications.min_severity` | `high` | `low` to `critical` | Announce incidents at this severity or above. |
| `notifications.notify_on_escalation` | `true` | | Announce again when the severity goes up. |
| `notifications.cooldown_seconds` | 600 | 0 to 86,400 | At most one announcement per incident in this time. |

Changed settings apply to new events after a restart. To apply them to
the past as well, [rebuild](#rebuilding).

- **Slow attackers** (one probe every half hour) end up in many small
  incidents. Raise `window_seconds` above the attacker's pace, and
  `idle_close_seconds` with it so the incident stays open in between.
- **Too many incidents of one kind:** first tune that detector or
  whitelist the source. Incidents only group what the detectors report.

## Notifications

With `incidents.notifications.enabled: true`, incidents at `min_severity`
or above are announced on the channels that are on under
`notifications` (Discord, Telegram, email, Slack, Teams), and again when
their severity goes up, at most once per `cooldown_seconds` and
incident. An escalation during that time is announced with the
incident's next event after it. The message has the incident's title,
severity, score, event count and stages, never event details or your
note.

They come on top of the notifications for single critical events, which
work as before. Slack's and Teams' own `min_severity` applies too. After
a restart, an incident that is still open may be announced once more.

## SIEM

With `incidents.siem_summary: true`, [SIEM forwarding](../README.md#siem-and-syslog-forwarding)
also sends one summary event (`event_type` `incident`) when an incident
opens, when its severity goes up and when it closes, to every
destination whose `min_severity` it meets. Its fields are in the
[field reference](../README.md#field-reference). Events that join an
incident don't cause another summary; they are forwarded themselves, as
before. The analyst's note is never sent.

## Live stream and reports

The incident cards on the main page follow the
[live event stream](../README.md#live-event-stream), so they change
within about a second; the incident list reloads every
`web.refresh_interval` seconds. [PDF reports](../README.md#reports) have
an *Incidents* section with the 15 highest-scoring incidents that had
events in the period, without those marked `false_positive`.

## API

Reading is open to every signed-in user (to everyone who can reach the
dashboard when accounts are off):

| Request | Returns |
|---|---|
| `GET /api/incidents` | A page of incidents: `entries`, `page`, `per_page`, `total`, `pages`, and the `summary` below |
| `GET /api/incidents/summary` | How many incidents are open, in all (`open`) and per severity |
| `GET /api/incidents/<id>` | One incident with its `timeline`, the ids of incidents it `led_to`, its `audit` log, and its `host`'s cached threat intel and block |
| `GET /api/incidents/<id>/events` | A page of its linked events, oldest first |

`GET /api/incidents` takes `page`, `per_page` (at most 100), `sort`
(`last_seen`, `first_seen`, `score`, `events` or `id`, highest or newest
first) and the filters `status`,
`analyst_status`, `severity`, `stage`, `actor`, `since` and `until` (ISO
8601; without a time zone they are UTC). `actor` is a plain address or
one of the keys the API returns, such as `net:2001:db8:1::/64`,
`mac:02:00:00:00:00:01`, `segment:eth0` or `victim:192.0.2.20`. An unknown value is a
`400` that names the parameter.

Two requests change something, for admins only, with the
`X-CSRF-Token` header the dashboard's other writes use:

| Request | Body |
|---|---|
| `POST /api/incidents/<id>/status` | `{"status": "acknowledged"}` |
| `POST /api/incidents/<id>/note` | `{"note": "..."}`, empty to clear it |

Both answer with the changed incident. Nothing in the API deletes an
incident.

## Command line

None of these starts a capture; each prints its result and exits with 0,
or 1 on an error.

```bash
python main.py --list-incidents                          # most recent first
python main.py --list-incidents --status open --severity high --limit 20
python main.py --show-incident 12
python main.py --set-incident-status 12 acknowledged
python main.py --rebuild-incidents
```

`--limit` is at most 200 here (default 50). Changes made with
`--set-incident-status` are in the audit log as user `cli`.

## Rebuilding

Incidents are computed from the stored events, so they can be computed
again:

```bash
python main.py --rebuild-incidents
```

Do this after changing the settings or stages, or once after upgrading
to give the events from before the upgrade their incidents (NetSentry
doesn't do that by itself).

- Stop NetSentry first. While another instance correlates into the
  database, the command refuses to run. After a crash, wait two minutes
  for its claim to expire.
- It happens in one transaction: if it fails, the old incidents are still
  there.
- Incidents get new ids, so old links to them stop working. Analyst
  status, note and audit log move to the new incident with the same
  actor and first event. Where the new settings leave no such incident,
  they are dropped.
- Incidents older than `keep_days` are deleted again right away.

## Several instances on one database

Only one process correlates per database at a time; a second one logs
that and runs without, taking over when the first one stops. A dashboard
started with `--web-only` only shows incidents and lets admins change
status and notes.

## Limits

- **An actor is an address.** An attacker who changes addresses is seen
  as several actors, and several people behind one NAT address as one.
  Events from the same host over IPv4 and IPv6 are two actors.
- **It only knows what the detectors report.** Quiet steps between two
  detections are missing from the timeline, and a false alarm becomes an
  incident like any other.
- **Two floods at one target** at the same time are one incident.
- **A port scan never links a victim**, because the event doesn't store
  which hosts were scanned; only brute force and floods do.
- **Floods stored before 3.8.0** don't name their target, so a rebuild
  groups them by source.
- **Past `max_open_incidents`**, new actors share an overflow incident per
  stage. That keeps a flood of fake sources from filling memory and the
  database, but those events are no longer told apart by actor.
- **Threat intel points come from the cache.** A source that was never
  looked up, because threat intel is off, its event type is below the
  lookup severity or a daily limit was reached, gets none. After a
  rebuild they can differ, because the cache has changed since.
- **Plugin events** count with their type's level, even when the plugin
  gave a single event another severity.
- **The desktop app** correlates and shows incidents, but sends no
  incident notifications or SIEM summaries.
- One NetSentry correlates its own database. It doesn't combine sensors.
