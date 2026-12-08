"""Tests for webhook URL validation in :mod:`src.webhooks.urls`. Nothing is
resolved for real: custom hosts get a fake resolver."""

from __future__ import annotations

from typing import List

import pytest

from src.webhooks.urls import (
    SLACK_HOSTS,
    TEAMS_HOSTS,
    WebhookURLError,
    host_matches,
    validate_webhook_url,
)

SLACK = "https://hooks.slack.com/services/T0000/B0000/abcdefghijklmnop"


def _resolver(*addresses: str):
    calls: List[str] = []

    def resolve(host: str) -> List[str]:
        calls.append(host)
        return list(addresses)

    resolve.calls = calls  # type: ignore[attr-defined]
    return resolve


@pytest.mark.parametrize(
    "url",
    [
        SLACK,
        "https://hooks.slack-gov.com/services/T/B/x",
        "https://HOOKS.SLACK.COM/services/T/B/x",
        "https://hooks.slack.com:443/services/T/B/x",
        "  https://hooks.slack.com/services/T/B/x  ",
    ],
)
def test_valid_slack_urls(url: str) -> None:
    checked = validate_webhook_url(url, SLACK_HOSTS)
    assert checked.host in SLACK_HOSTS
    assert checked.custom_host is False
    assert checked.url == url.strip()


@pytest.mark.parametrize(
    "url",
    [
        "https://prod-12.westus.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?sig=x",
        "https://contoso.webhook.office.com/webhookb2/abc",
        "https://default123.0a.environment.api.powerplatform.com/powerautomate/automations/direct/x",
        "https://something.azure.com/x",
    ],
)
def test_valid_teams_urls(url: str) -> None:
    assert validate_webhook_url(url, TEAMS_HOSTS).custom_host is False


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("", "no webhook URL is set"),
        (None, "no webhook URL is set"),
        ("http://hooks.slack.com/services/T/B/x", "must use https"),
        ("ftp://hooks.slack.com/x", "must use https"),
        ("hooks.slack.com/services/T/B/x", "must use https"),
        ("https:///services/x", "no host name"),
        ("https://user:pass@hooks.slack.com/services/x", "must not contain credentials"),
        ("https://token@hooks.slack.com/services/x", "must not contain credentials"),
        ("https://hooks.slack.com/serv ices/x", "spaces or control characters"),
        ("https://hooks.slack.com/x\nHost: evil", "spaces or control characters"),
        ("https://hooks.slack.com:99999/x", "malformed"),
        ("https://hooks.slack.com/" + "a" * 3000, "too long"),
        ("https://localhost/x", "local or internal name"),
        ("https://api.localhost/x", "local or internal name"),
        ("https://metadata.google.internal/computeMetadata/v1/", "local or internal name"),
        ("https://printer.local/x", "local or internal name"),
        ("https://127.0.0.1/x", "loopback, private"),
        ("https://10.1.2.3/x", "loopback, private"),
        ("https://192.168.1.10/x", "loopback, private"),
        ("https://172.16.0.1/x", "loopback, private"),
        ("https://100.64.0.1/x", "loopback, private"),
        ("https://169.254.169.254/latest/meta-data/", "loopback, private"),
        ("https://[::1]/x", "loopback, private"),
        ("https://[fd00:ec2::254]/x", "loopback, private"),
        ("https://[fe80::1]/x", "loopback, private"),
        ("https://[::ffff:127.0.0.1]/x", "loopback, private"),
        ("https://0.0.0.0/x", "loopback, private"),
        ("https://224.0.0.1/x", "loopback, private"),
        # shorthand IPv4 forms resolvers accept for 127.0.0.1
        ("https://2130706433/x", "loopback, private"),
        ("https://0x7f.1/x", "loopback, private"),
        ("https://127.1/x", "loopback, private"),
        ("https://evil.example.com/services/x", "is not one of hooks.slack.com"),
        ("https://hooks.slack.com.evil.example/x", "is not one of"),
        ("https://evilhooks.slack.com/x", "is not one of"),
    ],
)
def test_rejected_slack_urls(url: object, reason: str) -> None:
    with pytest.raises(WebhookURLError, match=reason.replace("(", r"\(").replace(")", r"\)")):
        validate_webhook_url(url, SLACK_HOSTS)


def test_teams_hosts_are_matched_on_whole_labels() -> None:
    with pytest.raises(WebhookURLError, match="is not one of"):
        validate_webhook_url("https://evil-logic.azure.com.attacker.net/x", TEAMS_HOSTS)
    with pytest.raises(WebhookURLError, match="is not one of"):
        validate_webhook_url("https://notazure.com/x", TEAMS_HOSTS)


def test_reasons_never_contain_the_url() -> None:
    secret = "https://user:supersecret@hooks.slack.com/services/T/B/tok3n"
    with pytest.raises(WebhookURLError) as raised:
        validate_webhook_url(secret, SLACK_HOSTS)
    assert "supersecret" not in str(raised.value) and "tok3n" not in str(raised.value)


def test_custom_host_needs_allow_custom_host() -> None:
    url = "https://chat.example.org/hooks/abc123"
    with pytest.raises(WebhookURLError, match="set allow_custom_host: true"):
        validate_webhook_url(url, SLACK_HOSTS, resolver=_resolver("93.184.216.34"))
    checked = validate_webhook_url(url, SLACK_HOSTS, allow_custom_host=True, resolver=_resolver("93.184.216.34"))
    assert checked.custom_host is True
    assert checked.host == "chat.example.org"


def test_custom_host_resolving_to_a_private_address_is_rejected() -> None:
    for address in ("10.0.0.5", "169.254.169.254", "::1", "fe80::1%eth0"):
        with pytest.raises(WebhookURLError, match="resolves to a loopback, private"):
            validate_webhook_url(
                "https://mattermost.example.org/hooks/x", SLACK_HOSTS, allow_custom_host=True,
                resolver=_resolver("93.184.216.34", address),
            )


def test_custom_host_never_allows_internal_targets() -> None:
    for url in ("https://127.0.0.1/hooks/x", "https://localhost/hooks/x", "http://chat.example.org/x",
                "https://u:p@chat.example.org/x"):
        with pytest.raises(WebhookURLError):
            validate_webhook_url(url, SLACK_HOSTS, allow_custom_host=True, resolver=_resolver("93.184.216.34"))


def test_custom_public_ip_literal_is_allowed_without_resolving() -> None:
    resolver = _resolver()
    checked = validate_webhook_url(
        "https://93.184.216.34/hooks/x", SLACK_HOSTS, allow_custom_host=True, resolver=resolver
    )
    assert checked.custom_host is True
    assert resolver.calls == []  # type: ignore[attr-defined]


def test_known_hosts_are_never_resolved() -> None:
    resolver = _resolver("10.0.0.1")
    validate_webhook_url(SLACK, SLACK_HOSTS, allow_custom_host=True, resolver=resolver)
    assert resolver.calls == []  # type: ignore[attr-defined]


def test_unresolvable_custom_host_is_left_to_fail_at_send_time() -> None:
    def fails(host: str) -> List[str]:
        raise OSError("no DNS")

    assert validate_webhook_url("https://chat.example.org/x", SLACK_HOSTS, True, resolver=fails).custom_host


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("hooks.slack.com", True),
        ("a.logic.azure.com", True),
        ("logic.azure.com", True),  # *.azure.com
        ("azure.com", False),
        ("xazure.com", False),
    ],
)
def test_host_matches(host: str, expected: bool) -> None:
    assert host_matches(host, SLACK_HOSTS + TEAMS_HOSTS) is expected
