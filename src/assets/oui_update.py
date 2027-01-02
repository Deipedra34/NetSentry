"""--update-oui: downloads the IEEE registry files. The only module of the
device inventory that uses the network, and it only ever runs when the
command is given."""

from __future__ import annotations

import io
import os
import ssl
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Optional, Tuple
from urllib.parse import urlsplit

from src.assets.oui import MAX_FILE_BYTES, REGISTRIES, OuiError, parse_registry

# file name -> (registry, official download address). Fixed: nothing from
# the configuration or the command line can change where this connects
SOURCES: Dict[str, Tuple[str, str]] = {
    "oui.csv": ("MA-L", "https://standards-oui.ieee.org/oui/oui.csv"),
    "mam.csv": ("MA-M", "https://standards-oui.ieee.org/oui28/mam.csv"),
    "oui36.csv": ("MA-S", "https://standards-oui.ieee.org/oui36/oui36.csv"),
}
TIMEOUT_SECONDS = 30
# each registry has thousands; fewer means something else was sent
MIN_ENTRIES = 1000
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


def check(name: str, body: bytes) -> int:
    """How many entries a downloaded file has. Raises UpdateError unless it
    is the registry it should be, and whole enough to replace an old one."""
    digits = REGISTRIES[SOURCES[name][0]]
    try:
        entries = parse_registry(io.StringIO(body.decode("utf-8", "replace"), newline=""))
    except OuiError as exc:
        raise UpdateError(f"the download is {exc}") from exc
    count = sum(len(prefix) == digits for prefix in entries)
    if count < MIN_ENTRIES:
        raise UpdateError(f"the download has only {count} usable entries, refused")
    return count


def update_file(path: Path, opener: Optional[Opener] = None) -> int:
    """Downloads the registry path is named after and puts it there. The
    old file stays until the new one is checked and completely written."""
    body = download(SOURCES[path.name][1], opener)
    count = check(path.name, body)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
        try:
            with os.fdopen(handle, "wb") as output:
                output.write(body)
            os.chmod(temporary, 0o644)  # mkstemp made it private, but it is public data
            os.replace(temporary, path)
        except BaseException:
            os.unlink(temporary)
            raise
    except OSError as exc:
        raise UpdateError(f"{path} can't be written: {exc.strerror or exc}") from exc
    return count


def run(paths: Iterable[str], opener: Optional[Opener] = None) -> int:
    """--update-oui: updates every file of assets.oui_paths that is named
    like an official one. Prints what happened to each; 0 if all worked."""
    wanted = [Path(path) for path in paths]
    known = [path for path in wanted if path.name in SOURCES]
    for path in wanted:
        if path not in known:
            print(f"{path}: skipped, only files named {', '.join(SOURCES)} can be downloaded.")
    if not known:
        print("Error: assets.oui_paths in config.yaml names no file to download.", file=sys.stderr)
        return 1
    failed = False
    for path in known:
        try:
            print(f"{path}: {update_file(path, opener)} entries from {SOURCES[path.name][1]}")
        except UpdateError as exc:
            failed = True
            print(f"Error: {path} was not updated: {exc}", file=sys.stderr)
    return 1 if failed else 0
