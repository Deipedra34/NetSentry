"""The stage of each event type (docs/incidents-design.md "Stages").

A simplified model made for NetSentry, not the official MITRE ATT&CK
matrix. BUILTIN_STAGES covers every built-in event type (EVENT_TYPES in
src/web.py, checked by a test); plugin types use the stage their plugin
declared; anything else is "other".
"""

from __future__ import annotations

from typing import Dict, Mapping, Optional

# in order: the first six are the progression stages, earliest first;
# anomaly and other never count as progression
STAGES = (
    "reconnaissance",
    "credential_access",
    "command_and_control",
    "exfiltration",
    "network_manipulation",
    "impact",
    "anomaly",
    "other",
)
PROGRESSION_STAGES = STAGES[:6]
DEFAULT_STAGE = "other"

STAGE_LABELS: Dict[str, str] = {
    "reconnaissance": "Reconnaissance",
    "credential_access": "Credential access",
    "command_and_control": "Command and control",
    "exfiltration": "Exfiltration",
    "network_manipulation": "Network manipulation",
    "impact": "Impact",
    "anomaly": "Anomaly",
    "other": "Other",
}

BUILTIN_STAGES: Dict[str, str] = {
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
    "RA_FLOOD": "network_manipulation",
    "ROGUE_DHCPV6_SERVER": "network_manipulation",
    "MAC_FLOODING": "network_manipulation",
    "SYN_FLOOD": "impact",
    "ICMP_FLOOD": "impact",
    "TRAFFIC_ANOMALY": "anomaly",
    "ML_ANOMALY": "anomaly",
    "ICMP_OVERSIZED": "anomaly",
    "NEW_DEVICE": "other",
}


def is_stage(value: object) -> bool:
    """True for one of STAGES."""
    return isinstance(value, str) and value in STAGES


def stage_rank(stage: str) -> Optional[int]:
    """The stage's position among PROGRESSION_STAGES, None for anomaly,
    other or anything unknown."""
    return PROGRESSION_STAGES.index(stage) if stage in PROGRESSION_STAGES else None


def stage_label(stage: str) -> str:
    """A stage's display name; unknown text is never echoed back."""
    return STAGE_LABELS.get(stage, STAGE_LABELS[DEFAULT_STAGE])


class StageTable:
    """Looks up an event type's stage: config overrides first, then the
    built-in table, then the plugin's declared stage, else "other".
    overrides must already be validated (validate_incidents())."""

    def __init__(self, overrides: Optional[Mapping[str, str]] = None) -> None:
        self._overrides = {k: v for k, v in (overrides or {}).items() if is_stage(v)}

    def stage(self, event_type: str) -> str:
        if event_type in self._overrides:
            return self._overrides[event_type]
        if event_type in BUILTIN_STAGES:
            return BUILTIN_STAGES[event_type]
        return _plugin_stage(event_type)


def _plugin_stage(event_type: str) -> str:
    """The stage a loaded plugin declared for its type, else "other"."""
    # imported here: the plugin registry pulls in the plugin loader,
    # which src/config.py (a user of this module) must not import
    from src.plugins import registry

    entry = registry.lookup(event_type)
    stage = getattr(entry, "stage", None) if entry is not None else None
    return stage if isinstance(stage, str) and is_stage(stage) else DEFAULT_STAGE
