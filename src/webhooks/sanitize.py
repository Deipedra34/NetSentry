"""Making untrusted event text safe to show in Slack and Teams.

Event fields carry text attackers control: DNS query names, TLS
certificate fields, hostnames, and the details strings quoting them. Shown
as they are, a crafted DNS name could ping a whole Slack channel
(<!channel>), place a clickable phishing link (<https://...|Reset your
password>, or a Teams [label](url)), or open a Teams <at> mention. So every
dynamic value goes through slack_text() or teams_text(), which:

- clean it like every other NetSentry output (src/siem/sanitize.py):
  control characters made visible, invalid UTF-8 replaced, length capped;
- escape what the platform treats as markup: &, < and > for Slack (which
  turns every <...> sequence -- mentions, channel links, URLs -- into plain
  text); angle brackets, HTML entities and markdown link syntax for Teams;
- break @channel / @here / @everyone with a zero-width space;
- "defang" URLs and domain names (hxxps[:]//evil[.]example) so chat
  clients don't turn them into links, the usual convention for showing
  indicators of compromise.

Mentions a message should carry come only from config.yaml, never from
event data -- see slack.py and teams.py.
"""

from __future__ import annotations

import re
from typing import Any, Callable

from src.siem.sanitize import clean_text, truncate

ZERO_WIDTH_SPACE = "​"

_SCHEME = re.compile(r"\b([A-Za-z][A-Za-z0-9+.-]{0,20})://")
_HTTP_SCHEME_TT = re.compile(r"(?<=h)tt(?=ps?\[:\]//)", re.IGNORECASE)
# a dot between two name labels, the next one starting with a letter:
# "evil.example.com" -> "evil[.]example[.]com", while IPs and numbers
# ("10.0.0.5", "3.5") are left alone
_DOMAIN_DOT = re.compile(r"(?<=[A-Za-z0-9_-])\.(?=[A-Za-z][A-Za-z0-9-]*)")
_BROADCAST_MENTION = re.compile(r"@(?=(channel|here|everyone|all)\b)", re.IGNORECASE)
_HTML_ENTITY = re.compile(r"&(?=#?[A-Za-z0-9]+;)")
_MARKDOWN_LINK = re.compile(r"\]\s*\(")


def defang(text: str) -> str:
    """URLs and domain names in text made unclickable: "https://evil.com/x"
    becomes "hxxps[:]//evil[.]com/x"."""
    text = _SCHEME.sub(r"\1[:]//", text)
    text = _HTTP_SCHEME_TT.sub("xx", text)
    return _DOMAIN_DOT.sub("[.]", text)


def neutralize_broadcast_mentions(text: str) -> str:
    """@channel, @here, @everyone and @all with a zero-width space after
    the @, so no platform reads them as a mention."""
    return _BROADCAST_MENTION.sub("@" + ZERO_WIDTH_SPACE, text)


def _fit(value: Any, max_length: int, transform: Callable[[str], str]) -> str:
    """transform(clean value), at most max_length characters. Shortens the
    input rather than the output, so an escape sequence is never cut in
    half."""
    text = clean_text(value, max_length)
    result = transform(text)
    while len(result) > max_length and text:
        # escaping can make the text several times longer; shrink in proportion
        keep = int(len(text) * max_length / len(result)) - 1
        text = truncate(text, max(keep, 0)) if keep > 0 else ""
        result = transform(text)
    return result[:max_length]


def _slack(text: str) -> str:
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return defang(neutralize_broadcast_mentions(text))


def _teams(text: str) -> str:
    # no HTML, and no <at>...</at> mention tags
    text = text.replace("<", "‹").replace(">", "›")
    # no &lt; style entities a client might decode back into tags
    text = _HTML_ENTITY.sub("&" + ZERO_WIDTH_SPACE, text)
    # no [label](url) markdown links
    text = _MARKDOWN_LINK.sub("]" + ZERO_WIDTH_SPACE + "(", text)
    return defang(neutralize_broadcast_mentions(text))


def slack_text(value: Any, max_length: int = 3000) -> str:
    """value as safe Slack mrkdwn/plain text, at most max_length characters."""
    return _fit(value, max_length, _slack)


def teams_text(value: Any, max_length: int = 3000) -> str:
    """value as safe Adaptive Card TextBlock text, at most max_length
    characters."""
    return _fit(value, max_length, _teams)
