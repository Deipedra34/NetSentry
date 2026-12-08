"""Webhook URL checks.

A webhook URL comes from config.yaml or the environment, and NetSentry
POSTs alert data to it from inside the monitored network. So before a
channel is enabled its URL must be https, carry no credentials, name a
host (never localhost, a private, link-local, metadata or other non-public
address -- server-side request forgery protection), and by default be one
of the product's own webhook hosts. allow_custom_host opens that last check
for self-hosted or compatible endpoints (Mattermost, a proxy); their name
is then resolved and every address it resolves to must be public.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Any, Callable, List, Optional, Sequence, Union
from urllib.parse import urlsplit

MAX_URL_LENGTH = 2048

SLACK_HOSTS = ("hooks.slack.com", "hooks.slack-gov.com")
# Teams Workflows ("When a Teams webhook request is received") hosts
TEAMS_HOSTS = ("*.logic.azure.com", "*.webhook.office.com", "*.powerplatform.com", "*.azure.com")

# host names that always mean "this machine" or a cloud metadata service
_INTERNAL_NAMES = {"localhost", "metadata", "metadata.google.internal", "instance-data"}
_INTERNAL_SUFFIXES = (".localhost", ".internal", ".local")
# hosts like "2130706433" or "0x7f.1" that socket functions read as IPv4
_NUMERIC_HOST = re.compile(r"^[0-9a-fx.]+$", re.IGNORECASE)

Resolver = Callable[[str], List[str]]
IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


class WebhookURLError(ValueError):
    """A webhook URL that must not be used, with a reason safe to log (it
    never contains the URL itself)."""


@dataclass(frozen=True)
class WebhookURL:
    """A checked webhook URL. custom_host is True if it was only accepted
    because of allow_custom_host."""

    url: str
    host: str
    custom_host: bool


def _as_ip(host: str) -> Optional[IPAddress]:
    """host as an IP address, including the shorthand forms (decimal,
    hex, octal, fewer dots) that resolvers accept for IPv4."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    if _NUMERIC_HOST.match(host):
        try:
            return ipaddress.ip_address(socket.inet_aton(host))
        except OSError:
            return None
    return None


def is_public_address(address: IPAddress) -> bool:
    """True only for globally routable unicast addresses: loopback,
    private, link-local (cloud metadata lives at 169.254.169.254),
    carrier-grade NAT, multicast and reserved ranges are all refused."""
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    return bool(address.is_global) and not address.is_multicast


def host_matches(host: str, patterns: Sequence[str]) -> bool:
    """True if host is one of patterns, where "*.example.com" means any
    subdomain of example.com (not example.com itself)."""
    for pattern in patterns:
        if pattern.startswith("*."):
            if host.endswith(pattern[1:]):
                return True
        elif host == pattern:
            return True
    return False


def _default_resolver(host: str) -> List[str]:
    # imported here: the SIEM transports module is only needed for custom hosts
    from src.siem.transports import resolve

    return [info[4][0] for info in resolve(host, 443, socket.SOCK_STREAM)]


def validate_webhook_url(
    url: Any,
    allowed_hosts: Sequence[str],
    allow_custom_host: bool = False,
    resolver: Optional[Resolver] = None,
) -> WebhookURL:
    """Checks url as described in the module docstring and returns it.
    Raises WebhookURLError with a loggable reason otherwise."""
    if not isinstance(url, str) or not url.strip():
        raise WebhookURLError("no webhook URL is set")
    url = url.strip()
    if len(url) > MAX_URL_LENGTH:
        raise WebhookURLError("the webhook URL is too long")
    if any(char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F for char in url):
        raise WebhookURLError("the webhook URL contains spaces or control characters")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise WebhookURLError("the webhook URL is malformed") from None
    if parts.scheme.lower() != "https":
        raise WebhookURLError("the webhook URL must use https")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise WebhookURLError("the webhook URL must not contain credentials (user:password@)")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise WebhookURLError("the webhook URL has no host name")
    if port == 0:
        raise WebhookURLError("the webhook URL has an invalid port")

    if host in _INTERNAL_NAMES or host.endswith(_INTERNAL_SUFFIXES):
        raise WebhookURLError(f"the webhook host {host} is a local or internal name")
    address = _as_ip(host)
    if address is not None and not is_public_address(address):
        raise WebhookURLError(
            "the webhook URL points to a loopback, private, link-local, metadata or reserved address"
        )

    if host_matches(host, allowed_hosts):
        return WebhookURL(url, host, custom_host=False)
    if not allow_custom_host:
        raise WebhookURLError(
            f"the webhook host {host} is not one of {', '.join(allowed_hosts)}; "
            "set allow_custom_host: true to use another endpoint"
        )

    if address is None:
        try:
            resolved = (resolver or _default_resolver)(host)
        except (OSError, ValueError):
            resolved = []  # unresolvable now; the request itself will fail
        for text in resolved:
            try:
                resolved_address = ipaddress.ip_address(text.split("%", 1)[0])
            except ValueError:
                continue
            if not is_public_address(resolved_address):
                raise WebhookURLError(
                    f"the webhook host {host} resolves to a loopback, private, link-local "
                    "or reserved address"
                )
    return WebhookURL(url, host, custom_host=True)


def mask_url(url: Any) -> str:
    """A webhook URL as it may be logged or shown: the host and the last 4
    characters of the path, e.g. "hooks.slack.com/...wXyZ". The rest of a
    webhook URL is the secret that lets anyone post to the channel, so it's
    never printed, and nor are credentials, the port or the query string."""
    if not isinstance(url, str) or not url.strip():
        return "(no URL)"
    try:
        parts = urlsplit(url.strip())
        host = (parts.hostname or "").lower()
    except ValueError:
        return "(invalid URL)"
    if not host:
        return "(invalid URL)"
    path = parts.path.rstrip("/")
    tail = path[-4:] if len(path) > 8 else ""
    return f"{host}/...{tail}" if tail else f"{host}/..."
