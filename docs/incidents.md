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
