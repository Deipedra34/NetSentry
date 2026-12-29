"""The stage table (src/incidents/stages.py)."""

from __future__ import annotations

from src.incidents.stages import (
    BUILTIN_STAGES,
    DEFAULT_STAGE,
    PROGRESSION_STAGES,
    STAGES,
    StageTable,
    is_stage,
    stage_label,
    stage_rank,
)
from src.web import EVENT_TYPES


def test_every_built_in_event_type_has_a_stage() -> None:
    # EVENT_TYPES is the authoritative list of built-in types: a new
    # detector must be given a stage here before this passes
    missing = [event_type for event_type in EVENT_TYPES if event_type not in BUILTIN_STAGES]
    assert missing == []


def test_table_names_only_known_types_and_stages() -> None:
    assert set(BUILTIN_STAGES) == set(EVENT_TYPES)
    assert all(is_stage(stage) for stage in BUILTIN_STAGES.values())


def test_required_mappings() -> None:
    expected = {
        "PORT_SCAN": "reconnaissance",
        "PING_SWEEP": "reconnaissance",
        "BRUTE_FORCE": "credential_access",
        "BEACONING": "command_and_control",
        "DNS_TUNNEL": "command_and_control",
        "TLS_ANOMALY": "command_and_control",
        "DATA_EXFILTRATION": "exfiltration",
        "ARP_SPOOF": "network_manipulation",
        "NDP_SPOOF": "network_manipulation",
        "ROGUE_DHCP_SERVER": "network_manipulation",
        "DHCP_STARVATION": "network_manipulation",
        "ROGUE_RA": "network_manipulation",
        "ROGUE_DHCPV6_SERVER": "network_manipulation",
        "SYN_FLOOD": "impact",
        "ICMP_FLOOD": "impact",
        "TRAFFIC_ANOMALY": "anomaly",
        "ML_ANOMALY": "anomaly",
    }
    for event_type, stage in expected.items():
        assert BUILTIN_STAGES[event_type] == stage


def test_rank_orders_progression_stages_only() -> None:
    assert [stage_rank(stage) for stage in PROGRESSION_STAGES] == list(range(6))
    assert stage_rank("anomaly") is None
    assert stage_rank("other") is None
    assert stage_rank("<script>") is None


def test_labels_never_echo_unknown_text() -> None:
    assert stage_label("command_and_control") == "Command and control"
    assert stage_label("<b>x</b>") == "Other"
    assert all(stage_label(stage) for stage in STAGES)


def test_table_lookup_order() -> None:
    table = StageTable({"PORT_SCAN": "anomaly", "BRUTE_FORCE": "not-a-stage"})
    assert table.stage("PORT_SCAN") == "anomaly"
    assert table.stage("BRUTE_FORCE") == "credential_access"
    assert table.stage("SOMETHING_NEW") == DEFAULT_STAGE
    assert table.stage("plugin_x_unregistered") == DEFAULT_STAGE
