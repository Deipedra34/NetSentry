# Device inventory design

This document describes how NetSentry builds an inventory of the devices
on the monitored network segment (`src/assets/`): what counts as a
device, how addresses are bound to it, the states, the limits, and what
the feature deliberately does not do. How to use it is in
[assets.md](assets.md).

## Goals

- **Passive.** The inventory is learned from packets NetSentry already
  captures. It never sends one: no ARP requests, pings, port probes,
  name lookups or subprocesses. The one exception is the explicit
  `--update-oui` command, which downloads the IEEE registry files. Tests
  scan the source for forbidden calls and run the whole feature with
  every send function patched to fail.
- **Bounded.** A flood of spoofed MAC addresses must not fill memory or
  the database.
- **Cheap.** One dictionary lookup for most packets, and one database
  transaction per flush interval instead of one write per packet.
- **Honest.** Guesses are labeled as guesses, conflicting observations
  are kept side by side, and nothing is attributed that wasn't seen.

## Non-goals

- Not authentication. A MAC address is trivially cloned; `approved` is a
  note to yourself, not a proof of identity.
- Not an active scanner. A device that never transmits is never seen.
- No scoring or blocking. Device data never changes an incident's score
  and its event types never reach the auto-blocker.

## What a device is

A device is a (segment, MAC address) pair. The segment is the interface
name, plus `.<vlan id>` for frames with an 802.1Q tag. The same MAC on
two segments is two devices.

The MAC is the Ethernet source address of the frame, never one claimed
in a payload alone. Multicast and broadcast addresses,
`00:00:00:00:00:00` and anything that isn't a valid MAC are ignored.

## Local networks

An address belongs to a device only if it is inside a local network of
the segment; the traffic of remote hosts carries the gateway's MAC, so
anything else would file the whole internet under the gateway. Local
networks come from, in this order:

1. `assets.local_networks` in config.yaml, for every interface;
2. the interface's own addresses and prefixes, read by the sniffer
   module from Scapy's routing data at startup and handed over as plain
   objects. A link-local route alone doesn't count.

If neither gives a network, the inventory is off for that interface and
a warning says so. Private ranges are never assumed to be local.

IPv6 link-local addresses (`fe80::/10`) are always on the segment, but
only when the segment has a local network at all.

## Bindings

| Source | Rank | Seen in |
| --- | --- | --- |
| `dhcp` | 4 | the address a DHCP ACK gives to a client MAC |
| `arp` | 3 | ARP sender address, when it matches the frame's source MAC |
| `ndp` | 3 | Neighbor Solicitation or Advertisement with a link-layer address option |
| `traffic` | 1 | the source address of any other packet |

- Each address keeps its strongest source.
- If an address is already bound to another device on the segment, both
  bindings are kept and marked as a conflict. No event is raised: ARP and
  NDP spoofing detection own that.
- Plain traffic never binds an address to a gateway, because a local
  address behind the gateway's MAC is a sign of spoofing, not a binding.
- A device keeps its `max_ips_per_asset` most recent addresses. IPv6
  privacy addresses rotate, so the oldest go first.

## Gateways and roles

A device is a `gateway` if it sends Router Advertisements, or if its MAC
was the source of packets from at least 10 different non-local addresses
within 300 seconds (for IPv6, different /64 networks). It is a
`dhcp_server` if it sends DHCP OFFER or ACK messages, and a `dns_server`
if it sends DNS responses from port 53. Roles are observations: once seen
they stay.

## Admission control

A new MAC is admitted only if fewer than `mac_flood.max_new_macs` new
MACs were admitted on its segment within `mac_flood.window_seconds`, and
only while fewer than `max_assets` devices are known. A refused MAC is
counted, not stored, and a warning is logged at most once a minute.

When the count of new MACs in the window goes over the limit, one
`MAC_FLOODING` event is raised for the segment, then none until the
cooldown (one window, at least a minute) is over. There is none while the
segment is learning, when every device is new. The refused MACs are
remembered, at most 10,000 of them, so that each is counted once and the
memory used doesn't depend on the size of the flood.

## States

| State | Meaning |
| --- | --- |
| `unknown` | seen after learning, not reviewed yet |
| `approved` | learned, or approved by a person |
| `ignored` | known, and never worth an event |

For the first `learning_hours` after the first observation on a segment,
new devices are stored as `approved` with `approved_by` set to
`learning`, and no event is raised. The start of learning is stored in
the database, so a restart doesn't begin it again. Afterwards new devices
are `unknown` and raise one `NEW_DEVICE` event each. The event waits up to
10 seconds for an address that isn't link-local. That it was decided is
stored with the device, so a restart doesn't raise it again.

Only an admin or the command line changes a state. A device is online if
it was seen within `online_threshold_minutes`, and stale if it wasn't
seen for `stale_after_days`. Stale devices are marked, never deleted.

## Events

| Type | Severity | Actor key | Stage |
| --- | --- | --- | --- |
| `NEW_DEVICE` | `new_device_severity` | the MAC | other |
| `MAC_FLOODING` | high | the segment | network_manipulation |

Type names follow the upper-case style of every other built-in type.
`NEW_DEVICE` isn't raised for approved or ignored devices, for a
whitelisted address, or for randomized MACs unless
`alert_on_randomized_mac` is on.

Incidents use each type's default level, not `new_device_severity`: the
events table doesn't store an event's own severity, and a rebuild has to
give the same score.

## Enrichment

- **Vendor**: from IEEE registry CSV files the user provides, by longest
  prefix. No vendor data ships with NetSentry. A MAC with the locally
  administered bit set is randomized or private and has no vendor.
- **OS hint**: the initial TTL class and the TCP SYN's option order and
  window, matched against a small data file. Low or medium confidence,
  shown as a hint and used for nothing else.
- **Hostname and vendor class**: DHCP options 12 and 60, only with
  `collect_hostnames` on, because names often contain a person's name.
- **Services**: a SYN-ACK from a local device records the TCP port.

## Storage

Six tables, added with `CREATE TABLE IF NOT EXISTS`; the events table is
not changed:

- `assets`: one row per device.
- `asset_addresses`: (device, address) with source, times and conflict.
- `asset_services`: (device, protocol, port) with times and count.
- `asset_audit`: append-only, the same shape as `block_audit`.
- `asset_segments`: when learning started on each segment.
- `asset_lease`: which process writes the inventory (below).

The writer has no thread of its own: a packet that arrives after the
flush interval has passed triggers the write, and so does shutdown.

Unlike incidents, the inventory can't be rebuilt from the events table:
an observation isn't an event.

## One writer

The inventory writer takes a lease like the incident correlator, with the
same code but in a table of its own, so neither depends on the other. A
second process finds it held, logs it
and doesn't write. `--web-only` only reads. State, label and note changes
are separate columns the writer never touches.

## Read-time context

Event and incident pages show the label, vendor and state of a known
device next to its address. It is looked up when the page is read and is
never stored with the event or incident, so a rebuild can't depend on it.

## Limits

- Only the monitored segment is visible; on a switched network that means
  a mirrored port.
- Randomized MACs make one phone look like many short-lived devices.
- OS hints are guesses from a handful of documented signatures.
