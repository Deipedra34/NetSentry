"""Settings of one benchmark run: the scale presets and their overrides.

Everything that changes what a run measures is here, so it can be
written into the result file and compared (benchmarks/compare.py refuses
runs whose seed, profile or counts differ).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from benchmarks import DEFAULT_SEED


class SettingsError(ValueError):
    """A setting is out of range; the message says which and why."""


@dataclass(frozen=True)
class Scale:
    """A preset of counts (see docs/performance-design.md "Scale")."""

    name: str
    packets: int
    hosts: int
    database_sizes: Tuple[int, ...]
    flood_packets: int
    # Scapy dissection is far slower than detection, so the parsing
    # benchmark uses fewer packets per profile
    parse_packets: int
    # events written one by one in the database insert benchmark (each
    # is its own transaction, so a few thousand already take seconds)
    insert_events: int


SCALES: Dict[str, Scale] = {
    "quick": Scale("quick", packets=5_000, hosts=500, database_sizes=(10_000,), flood_packets=150_000,
                   parse_packets=500, insert_events=1_000),
    "default": Scale("default", packets=50_000, hosts=5_000, database_sizes=(10_000, 100_000),
                     flood_packets=1_000_000, parse_packets=10_000, insert_events=5_000),
    "full": Scale("full", packets=200_000, hosts=50_000, database_sizes=(10_000, 100_000, 1_000_000),
                  flood_packets=3_000_000, parse_packets=50_000, insert_events=20_000),
}

DEFAULT_PROFILE = "benign_mix"
DEFAULT_REPETITIONS = 5
DEFAULT_WARMUP = 1
# a metric whose coefficient of variation is above this is flagged noisy
DEFAULT_NOISY_THRESHOLD = 0.10
# share of packets that belong to attack bursts (so events are produced)
DEFAULT_EVENT_SHARE = 0.005

# (lowest, highest) accepted for each numeric setting
LIMITS: Dict[str, Tuple[float, float]] = {
    "packets": (10, 50_000_000),
    "hosts": (1, 10_000_000),
    "flood_packets": (10, 100_000_000),
    "parse_packets": (10, 10_000_000),
    "insert_events": (10, 10_000_000),
    "repetitions": (1, 1_000),
    "warmup": (0, 100),
    "noisy_threshold": (0.001, 10.0),
    "event_share": (0.0, 0.5),
}
_WHOLE = {"packets", "hosts", "flood_packets", "parse_packets", "insert_events", "repetitions", "warmup"}


@dataclass(frozen=True)
class RunSettings:
    """What one run measures and how."""

    scale: str = "default"
    packets: int = SCALES["default"].packets
    hosts: int = SCALES["default"].hosts
    database_sizes: Tuple[int, ...] = SCALES["default"].database_sizes
    flood_packets: int = SCALES["default"].flood_packets
    parse_packets: int = SCALES["default"].parse_packets
    insert_events: int = SCALES["default"].insert_events
    profile: str = DEFAULT_PROFILE
    seed: int = DEFAULT_SEED
    repetitions: int = DEFAULT_REPETITIONS
    warmup: int = DEFAULT_WARMUP
    noisy_threshold: float = DEFAULT_NOISY_THRESHOLD
    event_share: float = DEFAULT_EVENT_SHARE
    # benchmark or group names to run; empty runs every benchmark
    only: Tuple[str, ...] = ()
    # where results go; None means a fresh temporary directory
    output_dir: Optional[Path] = field(default=None, compare=False)
    # a classic PCAP file to replay through the parser as well (read only)
    pcap: Optional[Path] = None

    def to_dict(self) -> Dict[str, Any]:
        """The settings as JSON-ready data (output_dir is left out: where
        the files went doesn't change what was measured)."""
        data = asdict(self)
        data.pop("output_dir")
        data["database_sizes"] = list(self.database_sizes)
        data["only"] = list(self.only)
        # the file's name, not where it is on this machine
        data["pcap"] = self.pcap.name if self.pcap is not None else None
        return data

    @property
    def warnings(self) -> Tuple[str, ...]:
        """Settings that are allowed but make the statistics weak."""
        if self.repetitions < DEFAULT_REPETITIONS:
            return (f"only {self.repetitions} timed repetition(s): fewer than {DEFAULT_REPETITIONS} "
                    "make the statistics weak",)
        return ()


def make_settings(scale: str = "default", **overrides: Any) -> RunSettings:
    """RunSettings for a scale preset, with any field overridden (None
    means "keep the preset"). Raises SettingsError for an unknown scale,
    an unknown field or a value out of range."""
    preset = SCALES.get(scale)
    if preset is None:
        raise SettingsError(f"unknown scale {scale!r}: use one of {', '.join(SCALES)}")
    known = set(RunSettings.__dataclass_fields__) - {"scale"}
    unknown = sorted(set(overrides) - known)
    if unknown:
        raise SettingsError(f"unknown setting(s): {', '.join(unknown)}")
    values: Dict[str, Any] = {
        "scale": preset.name,
        "packets": preset.packets,
        "hosts": preset.hosts,
        "database_sizes": preset.database_sizes,
        "flood_packets": preset.flood_packets,
        "parse_packets": preset.parse_packets,
        "insert_events": preset.insert_events,
    }
    values.update({key: value for key, value in overrides.items() if value is not None})
    for name, (low, high) in LIMITS.items():
        value = values.get(name, getattr(RunSettings, name))
        whole = name in _WHOLE
        if isinstance(value, bool) or not isinstance(value, int if whole else (int, float)):
            raise SettingsError(f"{name} must be {'a whole number' if whole else 'a number'}, not {value!r}")
        if not low <= value <= high:
            raise SettingsError(f"{name} must be between {low:g} and {high:g}, not {value!r}")
    sizes = tuple(values["database_sizes"])
    if not sizes or any(isinstance(n, bool) or not isinstance(n, int) or n < 1 for n in sizes):
        raise SettingsError("database_sizes must be positive whole numbers")
    values["database_sizes"] = sizes
    seed = values.get("seed", DEFAULT_SEED)
    if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
        raise SettingsError(f"seed must be a non-negative whole number, not {seed!r}")
    values["only"] = tuple(values.get("only", ()))
    for name in ("output_dir", "pcap"):
        if values.get(name) is not None:
            values[name] = Path(values[name])
    if values.get("pcap") is not None and not values["pcap"].is_file():
        raise SettingsError(f"pcap file {values['pcap']} does not exist")
    return RunSettings(**values)
