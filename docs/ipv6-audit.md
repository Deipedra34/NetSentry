# IPv6 audit

Every place NetSentry 3.3.0 assumed IPv4 (or handled IPv6 only by accident),
found before the IPv6 work in 3.4.0 started, so each change can be traced
back to a finding. Line numbers refer to the 3.3.0 sources.

How the list was built: searches for `ARP`, `0.0.0.0`, `::`, `ip_address(`,
`ip_network(`, `.version`, `is_private` / `is_global` / `is_link_local`,
`iptables`, `netsh`, `inet`, the `IP` Scapy layer, `split(":")` and
`f"{ip}:{port}"`-style formatting, plus a read of every detector, the
sniffer, the exporters and the dashboard templates.

Status legend: **fix** = changed in 3.4.0, **ok** = already handled IPv6
correctly (covered by new tests), **keep** = deliberately left as it is
(reason given).

## Capture and parsing

| Where | Finding | Status |
|---|---|---|
| `src/sniffer.py:223` `NetworkSniffer(bpf_filter="ip or arp")`, `main.py:93-94` `--bpf-filter` default | The default BPF filter drops every IPv6 packet before NetSentry sees it | **fix**: `ip or ip6 or arp` when `ipv6.enabled` |
| `src/sniffer.py:95` `if IP in packet:` | Only the IPv4 Scapy layer is parsed; IPv6 packets come out as a `PacketInfo` with no addresses, ports or protocol | **fix**: an IPv6 branch |
| `src/sniffer.py:98` `info.ip_length = ip.len` | Volume statistics only have a length for IPv4 (header + payload) | **fix**: IPv6 payload length + 40-byte header |
| `src/sniffer.py:116-121` `ICMP in packet` | ICMPv6 (next header 58) is never recognised, so echo requests, NDP and Router Advertisements are invisible | **fix** |
| `src/sniffer.py:84-93` ARP parsing | IPv4 neighbour discovery only; IPv6 uses ICMPv6 Neighbor Solicitation / Advertisement | **fix**: NDP fields |
| `src/sniffer.py:114` DHCP on UDP 67/68 | DHCPv6 (UDP 546/547) isn't parsed | **fix**: DHCPv6 message type and server identifier |
| IPv6 extension headers | Nothing walks the extension header chain (hop-by-hop, routing, fragment, destination options...), so the upper-layer protocol of such packets is unknown | **fix**: bounded walk |
| `src/packet_info.py` | No IP version, hop limit, extension header, fragment, NDP, RA or DHCPv6 fields | **fix** |
| `src/sniffer.py:167-191` `local_network_addresses()` | Already reads `conf.route6` and strips zone IDs | **ok** |
| `src/pcap_export.py:148` imports `scapy.utils.wrpcap` | The only other module that imports Scapy (it needs real packets to write a .pcap) | **keep**: nothing new imports Scapy |

## Address handling

| Where | Finding | Status |
|---|---|---|
| `src/detectors.py:1920` `_normalize_ip()` | Canonical form only; zone IDs and IPv4-mapped addresses (`::ffff:a.b.c.d`) aren't handled, so one host can be counted under two keys | **fix**: central helper `src/addresses.py` |
| `src/block_management.py:148-183` `_parse_addresses()`, `_unmapped()` | Zone-ID stripping and IPv4-mapped conversion written locally, by string split | **fix**: use the helper |
| `src/sniffer.py:188` `.split("%")[0]` | Zone ID stripped by string manipulation | **fix**: helper |
| `src/webhooks/urls.py:150` `.split("%", 1)[0]` | Same, for webhook host resolution (an SSRF guard with its own rules) | **keep**: separate concern, already IPv6-correct |
| No address classification | Nothing names link-local / unique local / multicast / documentation / IPv4-mapped ranges in one place | **fix**: `classify()` |
| No prefix aggregation | Every per-source counter keys on the exact address, which an IPv6 attacker defeats by rotating through their /64 | **fix**: `aggregation_key()` |

## Private / local / public checks (scattered)

| Where | Check | Status |
|---|---|---|
| `src/auto_block.py:132` `_is_private_or_local()` | `is_loopback or is_private or is_link_local`: IPv6 multicast (`ff00::/8`) passes as blockable | **fix**: shared `is_private_address()`, IPv4 results unchanged |
| `src/detectors.py:1334` `_is_internal()` | `is_multicast or not is_global` | **fix**: shared `is_public_address()`, IPv4 results unchanged |
| `src/threat_intel.py:53` `_is_lookup_candidate()` | `is_global and not is_multicast` (also used by `src/geoip.py:138,162`) | **fix**: shared helper; IPv4-mapped addresses are looked up as their IPv4 address |
| `src/siem/normalize.py:85` `_ip()` | Drops unspecified addresses; doesn't strip zones or unmap | **fix**: helper |
| `src/notifications.py:179` `source_ip not in ("", "0.0.0.0", "::")` | Literal comparison; `0:0::0` or `::ffff:0.0.0.0` slip through | **fix**: helper |
| `docker/healthcheck.py:27` `not in ("", "0.0.0.0", "::")` | Bind-address comparison for the health check, from config | **keep**: config value, not packet data |
| `src/web.py:364-372` `is_loopback_host()` | Already strips `[...]` and uses `ipaddress` | **ok** |

## Whitelists and CIDR lists

| Where | Finding | Status |
|---|---|---|
| `src/engine.py:218` `_parse_whitelist()` | `ip_network(entry)` raises on a zone ID; IPv4-mapped entries and sources never match their IPv4 form | **fix**: one shared parser/matcher |
| `src/auto_block.py:125` `_parse_whitelist()`, also used by `src/threat_intel.py:35` | Same | **fix** |
| `src/detectors.py:1171` (DHCP whitelist), `:1424` (beaconing `ignore_destinations`), `:1699` (exfiltration `ignore_destinations`) | Same, three more copies | **fix** |
| `src/block_management.py:230` `parse_whitelist()` | Skips bad entries; compares versions before `overlaps()` | **ok** (now shares the parser) |

## Detectors

| Detector | Finding | Status |
|---|---|---|
| `PortScanDetector` (`src/detectors.py:91`) | Per-exact-address counters; unbounded `defaultdict` | **fix**: /64 aggregation, bounded memory |
| `ArpSpoofDetector` (`:154`) | `src_ip == "0.0.0.0"` literal; ARP is IPv4-only by nature | **keep** for IPv4; IPv6 counterpart is the new `NDPSpoofingDetector` |
| `DosDetector` (`:209`) | Per-exact-address SYN counts; unbounded | **fix**: aggregation, bounded |
| `TrafficAnomalyDetector` (`:271`) | "Top source" counted per exact address | **fix**: aggregation for IPv6 |
| `DNSTunnelDetector` (`:360`) | Query rate per exact address; unbounded | **fix**: aggregation, bounded |
| `TLSAnomalyDetector` (`:512`) | Works on parsed fields, IPv6 handled once the sniffer parses TCP over IPv6 | **ok** (tests added) |
| `MLAnomalyDetector` / `src/ml_features.py` | Per-exact-address windows; unbounded dict; feature vector has no IP version | **fix**: aggregation, bounded; vector unchanged so old models load |
| `BruteForceDetector` (`:790`) | `f"{packet.dst_ip}:{packet.dst_port}"` is ambiguous for IPv6; per-exact-address | **fix**: `[addr]:port`, aggregation |
| `ICMPDetector` (`:945`) | `protocol == "ICMP"` and `icmp_type == 8` only, so ICMPv6 echo requests (type 128) are never counted | **fix** |
| `DHCPDetector` (`:1109`) | DHCPv4 only; `"0.0.0.0"` fallback source | **keep** for IPv4; IPv6 counterpart is the new `RogueDHCPv6Detector` |
| `BeaconingDetector` (`:1351`) | `f"{dst_ip}:{dst_port}"` in details | **fix**: `[addr]:port` |
| `ExfiltrationDetector` (`:1626`) | `_is_internal()` (see above) | **fix**: shared helper |

## Firewall and blocking

| Where | Finding | Status |
|---|---|---|
| `src/auto_block.py:72-74` `_linux_tool()` | Already picks `ip6tables` for IPv6 | **ok** |
| `src/auto_block.py:84-87` `netsh ... remoteip=` | `netsh` takes IPv6 addresses and prefixes in `remoteip` | **ok** |
| `src/auto_block.py:180-195` `AutoBlocker.maybe_block()` | No IPv6-specific safety: multicast, this machine's own IPv6 addresses and gateway aren't protected; no prefix blocking | **fix**: shared never-block rules, optional `block_prefix` |
| `src/block_management.py:39-41, 73-102` `parse_target()` | Already accepts IPv6, rejects zone IDs and ranges wider than /48 | **ok** (tests added) |
| `src/block_management.py:129-141` `NEVER_BLOCK_RANGES` | Already lists `::/128`, `::1/128`, `fe80::/10`, `ff00::/8`, `fc00::/7`, `::ffff:0:0/96` | **ok** |

## Enrichment and output

| Where | Finding | Status |
|---|---|---|
| `src/threat_intel.py:43, 320` `VIRUSTOTAL_URL.format(ip=ip)` | The address goes into the URL path unencoded (colons in IPv6) | **fix**: URL-encode |
| `src/threat_intel.py`, `src/geoip.py` cache keys | Keyed by whatever string the event carried, so two spellings of one IPv6 address are two cache entries | **fix**: canonical form |
| `src/pcap_export.py:32-40` `_sanitize()` | Collapses runs of `:` into one `_`, so different IPv6 addresses can map to the same file name (`2001:db8::1` and `2001:db8:1::`) | **fix**: consistent replacement |
| `src/siem/cef.py:48-77` | IPv6 already goes to `c6a2` / `c6a3` (CEF `src` / `dst` are IPv4 fields) | **ok** (tests added) |
| `src/siem/json_format.py`, ECS `source.ip` | Plain string, IPv6 fine | **ok** (tests added) |
| `src/webhooks/slack.py`, `teams.py` | Address shown as text, no splitting | **ok** (tests added) |
| `src/reports/pdf.py` | Table cells are wrapping paragraphs | **ok** (tests added for long addresses) |

## Database and dashboard

| Where | Finding | Status |
|---|---|---|
| `src/database.py:426-433` `log_event()` | Stores `source_ip` as given; a non-canonical IPv6 spelling becomes a separate source in grouping and filtering | **fix**: canonical form on write and in filters |
| `src/database.py:446-465` `get_events(source_ip=...)` | Exact string match: `2001:DB8::1` doesn't find `2001:db8::1` | **fix** |
| `src/database.py:672` `get_active_block()` | Same | **fix** |
| `src/web.py:40-56` `EVENT_TYPES` | No IPv6 event types | **fix** with the new detectors |
| `src/templates/dashboard.html:266, 284, 374, 388` | Fixed 10rem "Source IP" column; long IPv6 addresses overflow; no filter | **fix** |
| `src/templates/dashboard.html:406-432` `TYPE_COLORS`, `:131-139` badge styles | No entries for new event types | **fix** |
| `src/templates/blocks.html:143-146` | Input pattern and hint already allow IPv6 | **ok** |

## Deployment

| Where | Finding | Status |
|---|---|---|
| `docker-compose.yml` | Host networking: the container sees the host's IPv6 traffic; nothing documents it | **fix**: comment |
| `Dockerfile` | No IPv6 notes | **fix**: comment |
| `README.md` | "ip or arp" default, ARP-only and IPv4-only wording in several sections | **fix** |
