# Device discovery

NetSentry keeps a list of the devices on the network segment it
monitors: which MAC addresses it has seen, which IP addresses they use,
who made them, what services they offer, and when they were last there.
It raises an event when a device shows up that nobody knows, and when so
many new MAC addresses appear at once that it looks like a MAC flood.

It is **passive**. Everything is learned from packets NetSentry captures
anyway; it never sends one. There are no ARP requests, pings, port
probes or name lookups. The only command that uses the network is
`--update-oui`, and it runs only when you type it.

Use it only on networks you own or are authorized to monitor. A list of
who is on a network, and when, is personal data in many places.

How it works inside, and why, is in [assets-design.md](assets-design.md).

## Getting started

1. Start NetSentry as usual. The inventory is on by default.
2. For the first 24 hours (`learning_hours`) every device it sees on a
   segment is the baseline: stored as `approved`, by `learning`, without
   an event.
3. Look through the **Devices** page. Learning can't tell a good device
   from a bad one: an intruder who was already there is in the baseline
   too.
4. After that, a new device is `unknown` and raises one `NEW_DEVICE`
   event. Approve it, or ignore it if it should never be worth an event.

The start of learning is stored in the database, so a restart doesn't
begin it again. A segment seen for the first time later, such as another
interface or VLAN, has its own learning period.

If the log says that an interface's local networks are unknown, set them:

```yaml
assets:
  local_networks: [192.168.1.0/24]
```

Without them NetSentry can't tell a device on the segment from a remote
host behind the router, so it lists nothing rather than guess.

## What is recorded

| What | From |
|---|---|
| MAC address and segment | the source address of Ethernet frames; the interface, plus `.<vlan>` for tagged ones |
| IP addresses | DHCP acknowledgements, ARP, IPv6 neighbor discovery, and ordinary traffic, in that order of trust |
| Vendor | the IEEE registry file you provide (below) |
| Roles | `gateway`: sends router advertisements, or passes on packets of 10 or more remote hosts within 5 minutes. `dhcp_server` and `dns_server`: was seen answering |
| Services | TCP ports the device accepted a connection on |
| OS hint | the initial TTL and TCP options of a connection's first packet |
| Hostname, DHCP vendor class | DHCP requests, only with `collect_hostnames: true` |
| First and last seen | the packets' times |

Packet contents are not stored.

## States

| State | Meaning |
|---|---|
| `unknown` | new since learning ended, not reviewed |
| `approved` | learned, or approved by someone |
| `ignored` | known, and never worth an event |

**Approved is a note to yourself, not authentication.** A MAC address is
easily changed, and whoever clones an approved device's address is that
device as far as the inventory can tell.

A device is *online* if it was seen in the last 15 minutes
(`online_threshold_minutes`), and *stale* after 90 days without traffic
(`stale_after_days`). Stale devices are marked, never deleted.

## Events

| Event | Severity | When |
|---|---|---|
| `NEW_DEVICE` | medium (`new_device_severity`) | once per device that is new after learning. It waits up to 10 seconds for an IP address to show |
| `MAC_FLOODING` | high | more than 30 new MAC addresses on a segment within 60 seconds (`mac_flood`), not while learning, then at most once per window and minute |

There is no `NEW_DEVICE` for approved or ignored devices, for a
[whitelisted](../README.md#whitelisting) address, or for a randomized
MAC address unless `alert_on_randomized_mac` is on.

Both go where other events go: dashboard, live stream, notifications,
SIEM, reports and incidents. They notify like the critical event types,
so each new device is a message; turn `alert_on_new_device` off if that
is too much. **Neither ever causes an automatic block.**

In an incident both count with their type's usual severity, medium and
high. `new_device_severity` changes the event, not the incident's score.

During a flood, devices past the limit are counted but not stored, so
spoofed addresses can't fill the database. A real device that was
refused is listed when it sends again after the flood.

## On the dashboard

- **Devices** (`/devices`) lists them, with search, filters and sorting,
  and a CSV download. Filters are in the page's address.
- A device's own page has its addresses, services, events, state, label,
  note and audit log.
- The main page shows how many devices are known, online and unknown, and
  puts the label or vendor next to a known address in events. Incident
  pages do the same.

Changing a state, label (100 characters) or note (1000) needs the admin
role, and is written to the audit log (for a note only its length, not
its text). With dashboard accounts off, changes work only on a dashboard
that listens on localhost, from that machine.

An address marked as a conflict was seen with two devices at once. That
can be a spoofing attack, but also a failover pair or an address that was
just reassigned. The ARP and NDP spoofing detectors raise the events for
it; the inventory only shows both.

## From the command line

```bash
python main.py --list-devices --state unknown
python main.py --show-device 00:11:22:33:44:55
python main.py --approve-device 00:11:22:33:44:55
python main.py --approve-all-devices
python main.py --export-devices devices.csv   # never overwrites a file
python main.py --update-oui
```

None of them starts a capture.

## Vendor names

No vendor data ships with NetSentry. Until you add it, devices show as
"unknown vendor"; nothing else changes.

**With the command:**

```bash
python main.py --update-oui
```

It downloads the files named in `oui_paths` from the IEEE's own server,
over HTTPS with certificate checks and without following redirects to
other hosts. A file that isn't a whole registry is refused, and the old
one stays. NetSentry never does this by itself. Restart it afterwards to
use the new file.

**By hand**, for instance for a sensor without internet access: download
the file in a browser and put it in `data/` under the same name.

| File | Registry | Address |
|---|---|---|
| `data/oui.csv` | MA-L, enough for most devices | <https://standards-oui.ieee.org/oui/oui.csv> |
| `data/mam.csv` | MA-M, smaller blocks | <https://standards-oui.ieee.org/oui28/mam.csv> |
| `data/oui36.csv` | MA-S, the smallest blocks | <https://standards-oui.ieee.org/oui36/oui36.csv> |

List every file you use:

```yaml
assets:
  oui_paths: [data/oui.csv, data/mam.csv, data/oui36.csv]
```

If the command reports `CERTIFICATE_VERIFY_FAILED`, Python doesn't trust
the certificate it was shown: its root certificates are missing, or a
proxy on the way replaces certificates. Fix that, or download by hand.
There is no switch to skip the check.

## Settings

The `assets` section of `config.yaml`. A value outside its range is moved
to the nearest limit, with a warning at startup.

| Setting | Default | Range | Meaning |
|---|---|---|---|
| `enabled` | `true` | | Off: no inventory, events, pages or API. What is stored stays. |
| `learning_hours` | 24 | 0 to 2160 | Devices first seen this long after a segment's first packet are approved silently. 0: no learning. |
| `alert_on_new_device` | `true` | | The `NEW_DEVICE` event. |
| `new_device_severity` | `medium` | `low` to `critical` | Its severity. |
| `alert_on_randomized_mac` | `false` | | Also for randomized MAC addresses. |
| `local_networks` | `[]` | CIDR ranges | The segment's networks; empty: the interface's own. |
| `max_assets` | 5000 | 10 to 100,000 | Devices stored at most. |
| `max_ips_per_asset` | 32 | 1 to 256 | The most recent addresses kept per device. |
| `max_services_per_asset` | 256 | 1 to 4096 | Services kept per device. |
| `flush_interval_seconds` | 10 | 1 to 300 | How often changes are written to the database. |
| `online_threshold_minutes` | 15 | 1 to 1440 | Seen within this long is online. |
| `stale_after_days` | 90 | 1 to 3650 | Marked stale after this long. |
| `mac_flood.enabled` | `true` | | The `MAC_FLOODING` event. The limits below also apply without it. |
| `mac_flood.max_new_macs` | 30 | 1 to 10,000 | New addresses per segment and window that are still normal. |
| `mac_flood.window_seconds` | 60 | 1 to 3600 | The window. |
| `oui_paths` | `[data/oui.csv]` | | IEEE registry files. |
| `os_hints` | `true` | | Guess the operating system. |
| `collect_hostnames` | `false` | | Store DHCP host names and vendor classes. |
| `include_hostname_in_alerts` | `false` | | Put the host name into `NEW_DEVICE` events, and so into notifications and the SIEM. |

On a network with many phones, raise `max_new_macs` if the start of a
working day looks like a flood.

## API

Reading needs a viewer account, changing an admin and the `X-CSRF-Token`
header, as everywhere on the dashboard.

| Endpoint | |
|---|---|
| `GET /api/devices` | `state`, `online` (`true`, `false`), `role`, `vendor`, `interface`, `search`, `since`, `until` (ISO 8601), `sort`, `page`, `per_page` |
| `GET /api/devices/summary` | how many, online and unknown |
| `GET /api/devices/<id>` | one device with addresses, services and audit log |
| `GET /api/devices.csv` | the filtered list as a file |
| `POST /api/devices/<id>/state` | `{"state": "approved"}` |
| `POST /api/devices/<id>/label` | `{"label": "Printer, 2nd floor"}` |
| `POST /api/devices/<id>/note` | `{"note": "..."}` |
| `POST /api/devices/approve-all` | `{"confirm": true}` |

Nothing deletes devices. Items of `/api/events` have a `device` object
when the address belongs to a known device.

## Privacy

- Host names often contain a person's name ("Anna's iPhone"), so they are
  collected only when you turn `collect_hostnames` on, and put into
  alerts only when you turn on a second setting.
- The inventory stays in the local database. Vendor, MAC and IP address
  leave it only as part of events, on the channels you set up.
- First and last seen times show when people come and go. Tell them, and
  check what your local rules ask for.

## Limits

- **Only the monitored segment.** On a switched network a sensor sees its
  own traffic and broadcasts. For the rest it needs a mirrored (SPAN)
  port. Devices behind a router appear as the router.
- **Silent devices are never seen.** NetSentry doesn't ask, so a device
  that sends nothing isn't there.
- **MAC addresses can be cloned**, and then two devices look like one.
- **Randomized addresses** make one phone look like several devices over
  time, which is why they don't raise events by default.
- **OS hints are guesses** from a few documented patterns that systems
  share and users can change. They are shown and used for nothing else.
- **VLANs** need a capture filter that lets tagged frames through. The
  default one doesn't on most systems; use for example
  `--bpf-filter "ip or ip6 or arp or vlan"`.
- **It works on packets.** On a network that is completely silent, the
  last changes are written with the next packet or at shutdown.
- **It can't be rebuilt.** Events don't contain what the inventory knows,
  so `--rebuild-incidents` has no counterpart here. Back up the database.
- **One writer.** If two NetSentry processes use one database, only the
  first keeps the inventory; the other takes over when it is gone.
