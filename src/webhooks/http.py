"""POSTing a chat message to a webhook, with the safeguards every channel
shares.

- connect and read timeouts (5s / 10s, the same 10s budget the existing
  channels give a request);
- TLS certificates always verified, redirects never followed -- a webhook
  that answers with a redirect is treated as misconfigured, so a message
  can't be bounced to another host;
- HTTP 429 and 5xx are retried at most MAX_RETRIES times, waiting what
  Retry-After asks for (capped at MAX_RETRY_WAIT seconds) or 1s, 2s;
- anything else fails at once, and the caller decides which statuses are
  configuration errors.

Nothing here ever includes the URL in a result or log message: requests'
own exception text often does, so only the exception's kind is kept.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Optional

import requests

CONNECT_TIMEOUT = 5.0
READ_TIMEOUT = 10.0
MAX_RETRIES = 2
MAX_RETRY_WAIT = 30.0

# outcomes
SENT = "sent"
CONFIG_ERROR = "config_error"
RATE_LIMITED = "rate_limited"
SERVER_ERROR = "server_error"
HTTP_ERROR = "http_error"
TIMEOUT = "timeout"
TLS_ERROR = "tls_error"
CONNECTION_ERROR = "connection_error"
SKIPPED = "skipped"

# Slack answers errors with a short code like "invalid_token"; anything
# that doesn't look like one is left out of messages
_ERROR_CODE = re.compile(r"^[a-z][a-z0-9_]{1,40}$")


@dataclass(frozen=True)
class PostResult:
    """How a post went. detail is short and safe to log or print."""

    outcome: str
    status: Optional[int] = None
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.outcome == SENT


def status_class(status: int) -> str:
    """"2xx", "4xx", ... for a status code."""
    return f"{status // 100}xx"


def retry_after(value: Optional[str], now: Optional[datetime] = None) -> Optional[float]:
    """Seconds to wait from a Retry-After header: either a number of
    seconds or an HTTP date. None if it's missing or unreadable."""
    if not value:
        return None
    value = value.strip()
    try:
        return max(float(value), 0.0)
    except ValueError:
        pass
    try:
        moment = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return max((moment - (now or datetime.now(timezone.utc))).total_seconds(), 0.0)


def _detail(response: Any) -> str:
    status = response.status_code
    try:
        body = (response.text or "").strip()
    except Exception:  # noqa: BLE001 - the body is only decoration
        body = ""
    code = f" ({body})" if _ERROR_CODE.match(body) else ""
    return f"HTTP {status}{code}"


def post_json(
    url: str,
    body: bytes,
    is_config_error: Callable[[int], bool],
    post: Callable[..., Any] = requests.post,
    sleep: Callable[[float], None] = time.sleep,
    max_retries: int = MAX_RETRIES,
    max_wait: float = MAX_RETRY_WAIT,
) -> PostResult:
    """POSTs body (JSON) to url and reports how it went. Never raises for
    network or HTTP problems."""
    attempt = 0
    while True:
        try:
            response = post(
                url,
                data=body,
                headers={"Content-Type": "application/json; charset=utf-8"},
                timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
                allow_redirects=False,
                verify=True,
            )
        except requests.exceptions.Timeout:
            return PostResult(TIMEOUT, detail="timed out")
        except requests.exceptions.SSLError:
            return PostResult(TLS_ERROR, detail="TLS error (certificate not trusted?)")
        except requests.exceptions.ConnectionError:
            return PostResult(CONNECTION_ERROR, detail="could not connect")
        except requests.exceptions.RequestException as exc:
            return PostResult(CONNECTION_ERROR, detail=f"request failed ({exc.__class__.__name__})")

        status = int(response.status_code)
        if 200 <= status < 300:
            return PostResult(SENT, status, f"HTTP {status}")
        if 300 <= status < 400:
            return PostResult(CONFIG_ERROR, status, f"HTTP {status} redirect, not followed")
        if status == 429 or status >= 500:
            if attempt < max_retries:
                wait = retry_after(response.headers.get("Retry-After"))
                if wait is None:
                    wait = float(2 ** attempt)
                sleep(min(wait, max_wait))
                attempt += 1
                continue
            outcome = RATE_LIMITED if status == 429 else SERVER_ERROR
            return PostResult(outcome, status, f"{_detail(response)} after {max_retries} retries")
        if is_config_error(status):
            return PostResult(CONFIG_ERROR, status, _detail(response))
        return PostResult(HTTP_ERROR, status, _detail(response))


def describe_result(result: PostResult) -> str:
    """One line for --notify-test: "sent (HTTP 2xx)", "rejected (HTTP 4xx):
    HTTP 404 (no_service)", "failed: timed out", ... Never the URL."""
    if result.ok:
        return f"sent (HTTP {status_class(result.status or 200)})"
    if result.outcome == SKIPPED:
        return f"not sent: {result.detail}"
    if result.status is not None:
        verb = "rejected" if result.outcome == CONFIG_ERROR else "failed"
        return f"{verb} (HTTP {status_class(result.status)}): {result.detail}"
    return f"failed: {result.detail}"
