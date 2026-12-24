"""PCAP replay: frames from a capture file, through the real dissection.

Reads classic libpcap files (microsecond or nanosecond timestamps, either
byte order, Ethernet link type) with the standard library and turns every
frame into a PacketInfo with src/sniffer.py's decode_frame() and
parse_packet(), the same path live capture uses. It only ever reads the
file: no socket, no interface, nothing is sent. pcapng is not supported;
convert with `editcap -F pcap in.pcapng out.pcap`.

write_pcap() writes the same format, for tests and for turning generated
traffic into a file other tools can open.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import BinaryIO, Iterable, Iterator, List, Optional, Tuple

from src.packet_info import PacketInfo

MAGIC_MICROSECONDS = 0xA1B2C3D4
MAGIC_NANOSECONDS = 0xA1B23C4D
LINKTYPE_ETHERNET = 1
# no Ethernet frame (even with jumbo frames) is bigger; anything larger
# means a damaged file
MAX_RECORD_BYTES = 262_144
_GLOBAL_HEADER = 24
_RECORD_HEADER = 16


class PcapError(ValueError):
    """The file isn't a classic Ethernet PCAP, or is damaged."""


def _header(handle: BinaryIO) -> Tuple[str, int]:
    """(struct byte order, timestamp divisor) from the global header."""
    data = handle.read(_GLOBAL_HEADER)
    if len(data) < _GLOBAL_HEADER:
        raise PcapError("not a PCAP file: shorter than its header")
    for order in ("<", ">"):
        magic = struct.unpack(f"{order}I", data[:4])[0]
        if magic in (MAGIC_MICROSECONDS, MAGIC_NANOSECONDS):
            linktype = struct.unpack(f"{order}I", data[20:24])[0] & 0x0FFFFFFF
            if linktype != LINKTYPE_ETHERNET:
                raise PcapError(f"link type {linktype} is not supported (only Ethernet, 1)")
            return order, 1_000_000 if magic == MAGIC_MICROSECONDS else 1_000_000_000
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        raise PcapError("pcapng files are not supported: convert with editcap -F pcap")
    raise PcapError("not a PCAP file: unknown magic number")


def read_frames(path: Path, limit: Optional[int] = None) -> Iterator[Tuple[float, bytes]]:
    """(timestamp, frame bytes) for each record, at most limit of them. A
    truncated last record (a capture cut off mid-write) ends the file."""
    with Path(path).open("rb") as handle:
        order, divisor = _header(handle)
        record = struct.Struct(f"{order}IIII")
        count = 0
        while limit is None or count < limit:
            head = handle.read(_RECORD_HEADER)
            if len(head) < _RECORD_HEADER:
                return
            seconds, fraction, captured, _original = record.unpack(head)
            if captured > MAX_RECORD_BYTES:
                raise PcapError(f"record {count + 1} claims {captured} bytes; the file is damaged")
            data = handle.read(captured)
            if len(data) < captured:
                return
            yield seconds + fraction / divisor, data
            count += 1


def replay(path: Path, limit: Optional[int] = None) -> List[PacketInfo]:
    """The file's frames as PacketInfo objects, through the sniffer's own
    dissection. Frames parse_packet() rejects are skipped."""
    from src.sniffer import decode_frame, parse_packet

    packets: List[PacketInfo] = []
    for timestamp, data in read_frames(path, limit):
        packet = parse_packet(decode_frame(data, timestamp))
        if packet is not None:
            packet.raw_packet = None  # keep no Scapy object alive: detectors never use it
            packets.append(packet)
    return packets


def write_pcap(path: Path, frames: Iterable[Tuple[float, bytes]], nanoseconds: bool = False) -> int:
    """Writes (timestamp, frame) pairs as a little-endian classic PCAP
    file; returns how many records it wrote."""
    divisor = 1_000_000_000 if nanoseconds else 1_000_000
    magic = MAGIC_NANOSECONDS if nanoseconds else MAGIC_MICROSECONDS
    count = 0
    with Path(path).open("wb") as handle:
        handle.write(struct.pack("<IHHiIII", magic, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET))
        for timestamp, data in frames:
            seconds = int(timestamp)
            fraction = min(int(round((timestamp - seconds) * divisor)), divisor - 1)
            handle.write(struct.pack("<IIII", seconds, fraction, len(data), len(data)))
            handle.write(data)
            count += 1
    return count
