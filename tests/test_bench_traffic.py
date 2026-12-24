"""Tests for the deterministic synthetic traffic (benchmarks/traffic.py)."""

from __future__ import annotations

from collections import Counter
from typing import Dict

import pytest

from benchmarks import DEFAULT_SEED
from benchmarks.traffic import BLOCKED_JA3, PROFILES, TrafficGenerator, add_profile, fingerprint, generate

SAMPLE = 20_000


def composition(profile: str, count: int = SAMPLE, **kwargs: object) -> Dict[str, float]:
    kinds = Counter(name for name, _ in TrafficGenerator(hosts=200, **kwargs).stream(profile, count))  # type: ignore[arg-type]
    return {name: n / count for name, n in kinds.items()}


def assert_mix(profile: str, tolerance: float = 0.015, **kwargs: object) -> None:
    measured = composition(profile, **kwargs)
    for name, share in PROFILES[profile].shares.items():
        assert measured.get(name, 0.0) == pytest.approx(share, abs=tolerance), name


def test_the_same_seed_gives_a_byte_identical_sequence() -> None:
    first = generate("benign_mix", 3_000)
    second = generate("benign_mix", 3_000)
    assert fingerprint(first) == fingerprint(second)
    assert [vars(p) for p in first] == [vars(p) for p in second]


def test_different_seeds_differ() -> None:
    assert fingerprint(generate("benign_mix", 500, seed=1)) != fingerprint(generate("benign_mix", 500, seed=2))


def test_the_default_seed_is_used() -> None:
    assert TrafficGenerator().seed == DEFAULT_SEED


def test_timestamps_are_simulated_and_never_decrease() -> None:
    packets = generate("benign_mix", 5_000, rate=1_000.0)
    stamps = [p.timestamp for p in packets]
    assert stamps == sorted(stamps)
    assert stamps[0] > 1_700_000_000.0
    # about count / rate simulated seconds, with no real time involved
    assert stamps[-1] - stamps[0] == pytest.approx(5.0, rel=0.1)


def test_stream_and_packets_agree() -> None:
    streamed = [p for _, p in TrafficGenerator(seed=5).stream("benign_mix", 400)]
    assert fingerprint(streamed) == fingerprint(TrafficGenerator(seed=5).packets("benign_mix", 400))


def test_benign_mix_composition() -> None:
    assert_mix("benign_mix")


def test_benign_mix_sizes_are_bimodal() -> None:
    sizes = Counter(p.length for p in generate("benign_mix", SAMPLE)
                    if p.protocol == "TCP" and p.ip_version == 4 and p.dst_port != 22)
    tcp = sum(sizes.values())
    assert sizes[1514] / tcp > 0.35
    assert sizes[66] / tcp > 0.25
    assert all(p.ip_length == p.length - 14 for p in generate("benign_mix", 200) if p.ip_version)


def test_hosts_limit_the_internal_clients() -> None:
    packets = TrafficGenerator(hosts=10).packets("benign_mix", 5_000)
    clients = {
        p.src_ip for p in packets
        if p.src_ip and p.src_ip.startswith("10.0.") and int(p.src_ip.split(".")[2]) >= 4
    }
    assert 0 < len(clients) <= 10


def test_profiles_must_add_up() -> None:
    with pytest.raises(ValueError, match="add up to 1"):
        add_profile("broken", "", [("https", 0.5)])
    with pytest.raises(ValueError, match="no builder"):
        add_profile("broken", "", [("nope", 1.0)])


def test_bad_generator_arguments() -> None:
    with pytest.raises(ValueError):
        TrafficGenerator(hosts=0)
    with pytest.raises(ValueError):
        TrafficGenerator(rate=0)


def test_scan_heavy_composition_and_port_spread() -> None:
    assert_mix("scan_heavy")
    packets = generate("scan_heavy", 10_000)
    scans = [p for p in packets if p.src_ip and p.src_ip.startswith("198.51.100.")]
    by_scanner: Dict[str, set] = {}
    for packet in scans:
        assert packet.tcp_flags == "S"
        by_scanner.setdefault(packet.src_ip or "", set()).add(packet.dst_port)
    assert len(by_scanner) == 10
    assert min(len(ports) for ports in by_scanner.values()) > 300


def test_flood_composition_and_spoofed_sources() -> None:
    assert_mix("flood")
    packets = generate("flood", 10_000)
    v4 = [p for p in packets if p.dst_ip == "10.0.0.80"]
    assert len({p.src_ip for p in v4}) > 0.99 * len(v4)
    v6 = [p for p in packets if p.dst_ip == "fd12:3456:789a:1::80"]
    assert v6 and all(p.src_ip and p.src_ip.startswith("2606:4700:10:1:") for p in v6)
    assert len({p.src_ip for p in v6}) > 0.99 * len(v6)


def test_dns_heavy_composition_names_and_types() -> None:
    assert_mix("dns_heavy")
    queries = [p for p in generate("dns_heavy", SAMPLE) if p.dns_qname and p.dst_port == 53 and p.dns_qtype]
    first_labels = [len(p.dns_qname.split(".")[0]) for p in queries if p.dns_qname]
    long_share = sum(1 for n in first_labels if n > 30) / len(first_labels)
    assert long_share == pytest.approx(0.085, abs=0.02)  # 10% of the 85% varied queries
    types = Counter(p.dns_qtype for p in queries)
    assert types["A"] > types["AAAA"] > types["TXT"] > 0
    assert max(first_labels) <= 63


def test_tls_heavy_composition_and_certificates() -> None:
    assert_mix("tls_heavy")
    packets = generate("tls_heavy", SAMPLE)
    hellos = [p for p in packets if p.tls_ja3]
    blocked = sum(1 for p in hellos if p.tls_ja3 in BLOCKED_JA3)
    assert blocked / len(hellos) == pytest.approx(0.02, abs=0.01)
    certs = [p for p in packets if p.tls_cert_subject]
    self_signed = sum(1 for p in certs if p.tls_cert_subject == p.tls_cert_issuer)
    assert self_signed / len(certs) == pytest.approx(0.05, abs=0.02)
    assert all(p.tls_cert_not_before and p.tls_cert_not_after and p.tls_cert_not_before < p.tls_cert_not_after
               for p in certs)


def test_many_hosts_uses_every_source() -> None:
    assert_mix("many_hosts")
    packets = TrafficGenerator(hosts=2_000).packets("many_hosts", SAMPLE)
    sources = {p.src_ip for p in packets if p.ip_version == 4 or p.is_arp}
    assert 1_950 <= len(sources) <= 2_000
    public = [s for s in sources if s and not s.startswith("10.")]
    assert public and all(11 <= int(s.split(".")[0]) <= 99 for s in public)


def test_ipv6_mix_composition_and_fields() -> None:
    assert_mix("ipv6_mix")
    packets = generate("ipv6_mix", SAMPLE)
    v6 = [p for p in packets if p.ip_version == 6]
    assert len(v6) / len(packets) == pytest.approx(0.80, abs=0.015)
    ndp = [p for p in v6 if p.icmp_type in (135, 136)]
    assert ndp and all(p.hop_limit == 255 and p.ndp_target and p.ndp_lladdr for p in ndp)
    # benign: one address always comes with one MAC
    seen: Dict[str, str] = {}
    for p in ndp:
        address = p.ndp_target if p.icmp_type == 136 else p.src_ip
        mac = p.ndp_lladdr or ""
        assert seen.setdefault(address or "", mac) == mac
    ras = [p for p in v6 if p.icmp_type == 134]
    assert ras and {p.src_ip for p in ras} == {"fe80::1"}
    assert {p.dhcpv6_message_type for p in v6 if p.dhcpv6_message_type} == {"SOLICIT", "ADVERTISE"}


@pytest.mark.parametrize("profile", sorted(PROFILES))
def test_every_profile_is_deterministic_and_monotonic(profile: str) -> None:
    first = generate(profile, 1_000, seed=11)
    assert fingerprint(first) == fingerprint(generate(profile, 1_000, seed=11))
    stamps = [p.timestamp for p in first]
    assert stamps == sorted(stamps)


@pytest.mark.parametrize("share", [0.02, 0.1])
def test_attack_bursts_make_up_the_event_share(share: float) -> None:
    kinds = [name for name, _ in TrafficGenerator(event_share=share).stream("benign_mix", 50_000)]
    attacks = sum(1 for name in kinds if name.startswith("attack_"))
    assert attacks / len(kinds) == pytest.approx(share, rel=0.3)
    # bursts are 20 packets of one kind in a row
    runs = []
    previous = ""
    for name in kinds:
        if name.startswith("attack_"):
            if name == previous:
                runs[-1] += 1
            else:
                runs.append(1)
        previous = name
    assert set(runs) <= {20, 40, 60}


def test_no_event_share_means_no_attacks_and_an_unchanged_sequence() -> None:
    plain = TrafficGenerator(seed=3).packets("benign_mix", 2_000)
    assert fingerprint(plain) == fingerprint(TrafficGenerator(seed=3, event_share=0.0).packets("benign_mix", 2_000))
    assert not any(p.src_ip and p.src_ip.startswith("198.51.100.") for p in plain)


def test_attack_bursts_trigger_the_detectors() -> None:
    from src.config import Config
    from src.engine import build_detectors

    detectors = build_detectors(Config(), ["port_scan", "brute_force", "dns_tunnel"])
    fired: Counter = Counter()
    for packet in generate("benign_mix", 20_000, event_share=0.02):
        for detector in detectors:
            fired.update(event.event_type for event in detector.process_packet(packet))
    assert fired["PORT_SCAN"] > 0
    assert fired["BRUTE_FORCE"] > 0
    assert fired["DNS_TUNNEL"] > 0


def test_spoofed_flood_uses_a_fresh_source_for_almost_every_packet() -> None:
    from benchmarks.traffic import SPOOFED_KINDS

    stream = list(TrafficGenerator(hosts=10).stream("spoofed_flood", 6_500))
    assert {name for name, _ in stream} == set(SPOOFED_KINDS)
    sources = {(p.src_ip, p.src_mac) for _, p in stream}
    assert len(sources) > 0.95 * len(stream)
