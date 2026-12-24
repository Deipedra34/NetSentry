"""Tests for the PCAP replay source (benchmarks/pcap.py): it reads small
generated files through the real dissection and never opens a socket."""

from __future__ import annotations

import socket
import struct
from pathlib import Path

import pytest

from benchmarks import frames
from benchmarks.pcap import PcapError, read_frames, replay, write_pcap
from benchmarks.traffic import generate


def sample(path: Path, count: int = 200, nanoseconds: bool = False) -> list:
    packets = generate("benign_mix", count, seed=4)
    write_pcap(path, ((p.timestamp, frames.encode(p)) for p in packets), nanoseconds=nanoseconds)
    return packets


@pytest.fixture
def no_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("the replay source opened a socket")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.mark.parametrize("nanoseconds", [False, True])
def test_replay_round_trip(tmp_path: Path, nanoseconds: bool, no_sockets: None) -> None:
    path = tmp_path / "sample.pcap"
    packets = sample(path, nanoseconds=nanoseconds)
    replayed = replay(path)
    assert len(replayed) == len(packets)
    for original, parsed in zip(packets, replayed, strict=True):
        assert (parsed.src_ip, parsed.dst_ip, parsed.protocol, parsed.dst_port) == (
            original.src_ip, original.dst_ip, original.protocol, original.dst_port)
        assert parsed.timestamp == pytest.approx(original.timestamp, abs=1e-6)
        assert parsed.raw_packet is None


def test_limit_and_truncated_last_record(tmp_path: Path) -> None:
    path = tmp_path / "cut.pcap"
    sample(path, count=10)
    assert len(list(read_frames(path, limit=3))) == 3
    data = path.read_bytes()
    path.write_bytes(data[:-5])
    assert len(list(read_frames(path))) == 9


def test_big_endian_files(tmp_path: Path) -> None:
    frame = frames.encode(generate("benign_mix", 1)[0])
    path = tmp_path / "be.pcap"
    path.write_bytes(struct.pack(">IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
                     + struct.pack(">IIII", 100, 250_000, len(frame), len(frame)) + frame)
    assert list(read_frames(path)) == [(100.25, frame)]


@pytest.mark.parametrize("content, message", [
    (b"short", "shorter than its header"),
    (b"\x0a\x0d\x0d\x0a" + b"\0" * 20, "pcapng"),
    (b"\x00" * 24, "unknown magic"),
    (struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 113), "link type 113"),
    (struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + struct.pack("<IIII", 1, 0, 10**7, 10**7),
     "damaged"),
])
def test_bad_files_are_refused(tmp_path: Path, content: bytes, message: str) -> None:
    path = tmp_path / "bad.pcap"
    path.write_bytes(content)
    with pytest.raises(PcapError, match=message):
        list(read_frames(path))


def test_replay_only_reads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_sockets: None) -> None:
    path = tmp_path / "read-only.pcap"
    sample(path, count=20)
    path.chmod(0o444)
    modes = []
    original_open = Path.open

    def watching_open(self: Path, mode: str = "r", *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        modes.append(mode)
        return original_open(self, mode, *args, **kwargs)  # type: ignore[call-overload]

    monkeypatch.setattr(Path, "open", watching_open)
    assert len(replay(path)) == 20
    assert modes == ["rb"]
