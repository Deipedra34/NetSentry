"""What Slack and Teams channels share: URL checks at startup, delivery off
the capture thread, and how failures are reported.

A channel's webhook URL is checked once, when it's built; an invalid one
disables only that channel, with an error naming the reason. Messages are
handed to a DestinationSender (src/siem/sender.py) -- the same bounded
queue and daemon thread SIEM forwarding uses -- so a slow webhook, or a
Retry-After wait, never holds up packet processing or another channel.

Failures are logged without the URL (only mask_url's host and last 4
characters): a configuration error (the webhook was deleted, its token
revoked, its channel archived, ...) once, after which the channel stops
sending until NetSentry restarts; anything else as a warning at most once
a minute, counting what was suppressed in between.
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any, Callable, Dict, Optional, Sequence

import requests

from src.siem.sender import DestinationSender
from src.siem.transports import Transport
from src.webhooks.alert import Alert
from src.webhooks.http import CONFIG_ERROR, SKIPPED, PostResult, post_json
from src.webhooks.urls import Resolver, WebhookURLError, mask_url, validate_webhook_url

logger = logging.getLogger("netsentry.notifications")

# messages held per channel while its webhook is slow; the oldest are dropped beyond this
QUEUE_SIZE = 100
FAILURE_WARNING_INTERVAL = 60.0


class _Open:
    def close(self) -> None:
        pass


class _WebhookTransport(Transport):
    """Lets a DestinationSender deliver to a channel. send() never raises:
    the channel retries (within bounds) and reports failures itself, so
    the sender just moves on to the next message."""

    kind = "webhook"

    def __init__(self, channel: "WebhookChannel") -> None:
        super().__init__(host="", port=443)
        self.channel = channel

    @property
    def target(self) -> str:
        return self.channel.masked_url

    def connect(self) -> None:
        self._sock = _Open()

    def send(self, payload: bytes) -> None:
        self.channel.deliver(payload)


class WebhookChannel:
    """Base class: subclasses set name, label and allowed_hosts and
    implement build() and is_config_error().

    post, sleep and clock are injectable so tests never touch the network
    or sleep; background=False delivers in the caller's thread (tests and
    --notify-test)."""

    name = "webhook"
    label = "Webhook"
    allowed_hosts: Sequence[str] = ()

    def __init__(
        self,
        settings: Any,
        sensor: Optional[str] = None,
        post: Optional[Callable[..., Any]] = None,
        sleep: Optional[Callable[[float], None]] = None,
        clock: Callable[[], float] = time.monotonic,
        resolver: Optional[Resolver] = None,
        background: bool = True,
    ) -> None:
        self.settings = settings
        self.sensor = sensor
        # looked up now rather than when this module was imported
        self.post = post if post is not None else requests.post
        self.sleep = sleep if sleep is not None else time.sleep
        self.clock = clock
        self.enabled = bool(settings.enabled)
        self.masked_url = mask_url(settings.webhook_url)
        self.url: Optional[str] = None
        # why the channel can't send at all (invalid URL)
        self.error: Optional[str] = None
        # set after the webhook rejected a message as misconfigured
        self.config_error: Optional[str] = None
        self.sent = 0
        self.failed = 0
        self._failures_since_warning = 0
        self._last_failure_warning = float("-inf")
        self._sender: Optional[DestinationSender] = None

        if not self.enabled:
            return
        self._check_url(resolver)
        self._check_settings()
        if self.usable and background:
            self._sender = DestinationSender(
                self.name,
                _WebhookTransport(self),
                lambda record: record["payload"],
                queue_size=QUEUE_SIZE,
                label=f"{self.label} notifications",
            )
            self._sender.start()

    # --- setup ------------------------------------------------------------

    def _check_url(self, resolver: Optional[Resolver]) -> None:
        try:
            checked = validate_webhook_url(
                self.settings.webhook_url,
                self.allowed_hosts,
                allow_custom_host=bool(self.settings.allow_custom_host),
                resolver=resolver,
            )
        except WebhookURLError as exc:
            self.error = f"invalid webhook URL: {exc}"
            logger.error(
                "%s notifications are disabled: %s (webhook %s)", self.label, self.error, self.masked_url
            )
            return
        self.url = checked.url
        if checked.custom_host:
            logger.warning(
                "%s notifications use the custom webhook host %s (allow_custom_host: true). "
                "Make sure you trust it: every alert is sent there.",
                self.label,
                checked.host,
            )

    def _check_settings(self) -> None:
        """Hook for channel-specific settings checks."""

    @property
    def usable(self) -> bool:
        return self.enabled and self.url is not None

    @property
    def min_severity(self) -> str:
        return str(self.settings.min_severity or "low").lower()

    # --- messages ---------------------------------------------------------

    def build(self, alert: Alert) -> Dict[str, Any]:
        raise NotImplementedError

    def is_config_error(self, status: int) -> bool:
        raise NotImplementedError

    def encode(self, alert: Alert) -> bytes:
        return json.dumps(self.build(alert), ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    def notify(self, alert: Alert) -> None:
        """Sends alert -- queued for the channel's own thread, so this
        returns at once. Never raises."""
        if not self.usable:
            return
        payload = self.encode(alert)
        if self._sender is not None:
            self._sender.submit({"payload": payload})
        else:
            self.deliver(payload)

    def send_test(self, alert: Alert) -> PostResult:
        """Sends alert right away and returns how it went, for --notify-test."""
        if not self.usable:
            return PostResult(SKIPPED, detail=self.error or "disabled")
        return self.deliver(self.encode(alert))

    def deliver(self, payload: bytes) -> PostResult:
        """Posts one message and reports how it went. Never raises."""
        if self.url is None:
            return PostResult(SKIPPED, detail=self.error or "disabled")
        if self.config_error is not None:
            logger.debug("%s notification skipped: the webhook was rejected earlier", self.label)
            return PostResult(SKIPPED, detail=f"not sent: the webhook was rejected earlier ({self.config_error})")
        try:
            result = post_json(self.url, payload, self.is_config_error, post=self.post, sleep=self.sleep)
        except Exception as exc:  # noqa: BLE001 - a broken channel must not take anything else down
            result = PostResult("error", detail=f"unexpected error ({exc.__class__.__name__})")
        if result.ok:
            self.sent += 1
        elif result.outcome == CONFIG_ERROR:
            self.failed += 1
            self.config_error = result.detail
            logger.error(
                "%s webhook %s rejected the message (%s): the webhook URL is probably wrong, "
                "revoked, or its channel is gone. No more %s notifications are sent until "
                "NetSentry restarts.",
                self.label, self.masked_url, result.detail, self.label,
            )
        else:
            self.failed += 1
            self._warn_failure(result)
        return result

    def _warn_failure(self, result: PostResult) -> None:
        self._failures_since_warning += 1
        now = self.clock()
        if now - self._last_failure_warning < FAILURE_WARNING_INTERVAL:
            return
        suppressed = self._failures_since_warning - 1
        logger.warning(
            "%s notification to %s failed: %s%s",
            self.label,
            self.masked_url,
            result.detail,
            f" ({suppressed} more failure(s) since the last warning)" if suppressed else "",
        )
        self._failures_since_warning = 0
        self._last_failure_warning = now

    def close(self, timeout: float = 2.0) -> None:
        """Sends what's still queued for about timeout seconds, then stops."""
        if self._sender is not None:
            self._sender.stop(timeout)
