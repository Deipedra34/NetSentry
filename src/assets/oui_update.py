"""--update-oui: downloads the IEEE registry files. The only module of the
device inventory that uses the network, and it only ever runs when the
command is given."""

from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, Optional, Tuple
from urllib.parse import urlsplit

from src.assets.oui import MAX_FILE_BYTES

# file name -> (registry, official download address). Fixed: nothing from
# the configuration or the command line can change where this connects
SOURCES: Dict[str, Tuple[str, str]] = {
    "oui.csv": ("MA-L", "https://standards-oui.ieee.org/oui/oui.csv"),
    "mam.csv": ("MA-M", "https://standards-oui.ieee.org/oui28/mam.csv"),
    "oui36.csv": ("MA-S", "https://standards-oui.ieee.org/oui36/oui36.csv"),
}
TIMEOUT_SECONDS = 30
_CHUNK = 64 * 1024

Opener = Callable[..., Any]


class UpdateError(RuntimeError):
    """A download that can't be used; the message says why."""


class SameHostRedirects(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to https on the same host."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        old, new = urlsplit(req.full_url), urlsplit(newurl)
        if new.scheme != "https" or new.netloc.lower() != old.netloc.lower():
            raise UpdateError(f"the server redirected to another address ({new.scheme}://{new.netloc}), refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _default_opener() -> Opener:
    # the default context verifies the certificate and the host name
    context = ssl.create_default_context()
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), SameHostRedirects()).open


def download(url: str, opener: Optional[Opener] = None, max_bytes: int = MAX_FILE_BYTES) -> bytes:
    """The body at url, at most max_bytes. Raises UpdateError."""
    if not url.startswith("https://"):
        raise UpdateError("only https addresses are downloaded")
    request = urllib.request.Request(url, headers={"User-Agent": "oui-update/1.0"})
    body = bytearray()
    try:
        with (opener or _default_opener())(request, timeout=TIMEOUT_SECONDS) as response:
            if response.status != 200:
                raise UpdateError(f"the server answered with HTTP status {response.status}")
            while chunk := response.read(_CHUNK):
                body += chunk
                if len(body) > max_bytes:
                    raise UpdateError(f"the file is larger than {max_bytes} bytes, refused")
    except urllib.error.HTTPError as exc:
        raise UpdateError(f"the server answered with HTTP status {exc.code}") from exc
    except (OSError, ValueError) as exc:  # URLError, timeouts and certificate errors are OSErrors
        raise UpdateError(f"the download failed: {getattr(exc, 'reason', None) or exc}") from exc
    return bytes(body)
