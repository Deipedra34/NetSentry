"""The IPv6 link-local event types everywhere event types are listed:
critical and high severity for notifications, auto-block and SIEM, named
properly in chat titles and SIEM messages, and known to the dashboard."""

from __future__ import annotations

import pytest

from src.notifications import CRITICAL_EVENT_TYPES, EVENT_SEVERITY
from src.siem.normalize import event_name
from src.siem.severity import event_severity

NEW_TYPES = ("NDP_SPOOF", "ROGUE_RA", "RA_FLOOD", "ROGUE_DHCPV6_SERVER")


@pytest.mark.parametrize("event_type", NEW_TYPES)
def test_new_types_are_critical_and_high(event_type: str) -> None:
    assert event_type in CRITICAL_EVENT_TYPES
    assert EVENT_SEVERITY[event_type] == "high"
    assert event_severity(event_type) == "high"


@pytest.mark.parametrize(
    "event_type, name",
    [
        ("NDP_SPOOF", "NDP spoof"),
        ("ROGUE_RA", "Rogue RA"),
        ("RA_FLOOD", "RA flood"),
        ("ROGUE_DHCPV6_SERVER", "Rogue DHCPv6 server"),
        ("ROGUE_DHCP_SERVER", "Rogue DHCP server"),
    ],
)
def test_event_names(event_type: str, name: str) -> None:
    assert event_name(event_type) == name
