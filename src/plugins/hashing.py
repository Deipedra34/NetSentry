"""SHA-256 hashes of plugin code, and the pins in config.yaml.

read_sources() reads a plugin's files exactly once; the loader hashes and
then compiles those same bytes, so nothing can swap a file between the
check and the import. --plugins-hash prints plugin_hash() of the same
bytes, so a pin always matches what would be imported.

A single-file plugin's hash is the SHA-256 of its bytes -- what
`sha256sum plugins/<name>.py` prints. A package's hash covers every .py
file, sorted by relative path: for each file, its path (UTF-8, forward
slashes), a NUL byte, its length as 8 bytes big-endian, then its bytes.
The length makes the framing unambiguous.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Dict

from src.plugins.naming import PluginRefused
from src.plugins.paths import PluginLocation

# a plugin file larger than this is refused rather than read
MAX_FILE_BYTES = 1024 * 1024


def read_sources(location: PluginLocation) -> Dict[str, bytes]:
    """{relative path: bytes} for every file of the plugin, each read once.
    Raises PluginRefused for an unreadable or oversized file."""
    sources: Dict[str, bytes] = {}
    for path in location.files:
        relative = location.relative(path)
        shown = f"{location.display}{relative}" if location.kind == "package" else location.display
        try:
            with open(path, "rb") as handle:
                data = handle.read(MAX_FILE_BYTES + 1)
        except OSError as exc:
            raise PluginRefused(f"{shown} could not be read: {exc.strerror or exc.__class__.__name__}") from None
        if len(data) > MAX_FILE_BYTES:
            raise PluginRefused(f"{shown} is larger than {MAX_FILE_BYTES} bytes")
        sources[relative] = data
    return sources


def file_hash(data: bytes) -> str:
    """The SHA-256 of one plugin file's bytes, as lower-case hex."""
    return hashlib.sha256(data).hexdigest()


def package_hash(sources: Dict[str, bytes]) -> str:
    """The SHA-256 over every file of a package plugin (see the module
    docstring for the framing), as lower-case hex."""
    digest = hashlib.sha256()
    for relative in sorted(sources):
        data = sources[relative]
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return digest.hexdigest()


def plugin_hash(location: PluginLocation, sources: Dict[str, bytes]) -> str:
    """The pin for a plugin's code: file_hash() for a single file,
    package_hash() for a package."""
    if location.kind == "file":
        return file_hash(sources[location.relative(location.root)])
    return package_hash(sources)


def verify_pin(display: str, expected: str, actual: str, require_hash: bool) -> bool:
    """Checks a plugin's hash against its pin (expected, "" when unpinned),
    comparing in constant time. Returns True if it is pinned and matches,
    False if it is unpinned and that's allowed. Raises PluginRefused on a
    mismatch (naming both hashes) or an unpinned plugin with require_hash."""
    if not expected:
        if require_hash:
            raise PluginRefused(
                f"{display} has no sha256 pin and plugins.require_hash is on "
                f"(its hash is {actual}; see --plugins-hash)"
            )
        return False
    if not hmac.compare_digest(expected.strip().lower().encode("ascii", "replace"), actual.encode("ascii")):
        raise PluginRefused(f"{display} does not match its sha256 pin: expected {expected}, actual {actual}")
    return True
