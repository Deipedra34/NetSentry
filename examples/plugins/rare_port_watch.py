"""rare_port_watch: reports the first connection attempt to a host on a
port outside an allowlist.

On a quiet network the services people connect to hardly change. A new
(destination, port) pair -- a host suddenly reached on 4444 or 8081 --
is worth a look: a backdoor, a test server left running, or a scan. The
pairs already seen are kept in this plugin's state file
(data/plugins/rare_port_watch/state.json), so a restart doesn't report
them again. Enable it in config.yaml:

    plugins:
      enabled: true
      load:
        - name: rare_port_watch
          config:
            allowed_ports: [22, 53, 80, 443]   # optional; never reported
            max_pairs: 2000                     # optional; 1 to 4000

When max_pairs is reached the oldest pair is forgotten, so the state
file stays well under NetSentry's 256 KiB cap.
"""

from src.plugins.api import BasePlugin, PluginEvent, PluginInfo

DEFAULT_ALLOWED_PORTS = (22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 853, 993, 995)
MAX_ALLOWED_PORTS = 1024
DEFAULT_MAX_PAIRS = 2000
MAX_PAIRS_LIMIT = 4000
STATE_KEY = "seen"


def parse_allowed_ports(value):
    """The allowlist as a frozenset. Raises ValueError for anything that
    isn't a list of up to MAX_ALLOWED_PORTS ports (1-65535)."""
    if value is None:
        return frozenset(DEFAULT_ALLOWED_PORTS)
    if not isinstance(value, (list, tuple)) or len(value) > MAX_ALLOWED_PORTS:
        raise ValueError(f"allowed_ports must be a list of up to {MAX_ALLOWED_PORTS} port numbers")
    ports = set()
    for port in value:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError(f"invalid port {port!r}: use whole numbers from 1 to 65535")
        ports.add(port)
    return frozenset(ports)


def parse_max_pairs(value):
    """max_pairs as an int from 1 to MAX_PAIRS_LIMIT."""
    if value is None:
        return DEFAULT_MAX_PAIRS
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_PAIRS_LIMIT:
        raise ValueError(f"max_pairs must be a whole number from 1 to {MAX_PAIRS_LIMIT}")
    return value


def pair_key(address, port):
    return f"{address}|{port}"


class RarePortWatch(BasePlugin):
    info = PluginInfo(
        name="rare_port_watch",
        version="1.0.0",
        api_version=1,
        description="Reports the first connection attempt to a host on a port outside an allowlist.",
        author="NetSentry examples",
        event_types={
            "new_port": {
                "label": "New destination port",
                "default_severity": "low",
                "description": "The first connection attempt seen to this host on this port.",
            },
        },
    )

    def setup(self, ctx):
        super().setup(ctx)
        self.allowed = parse_allowed_ports(ctx.settings.get("allowed_ports"))
        self.max_pairs = parse_max_pairs(ctx.settings.get("max_pairs"))
        # insertion-ordered: the first key is the oldest pair
        self.seen = {}
        stored = ctx.state.get(STATE_KEY, []) if ctx.state is not None else []
        if isinstance(stored, list):
            for key in stored[-self.max_pairs:]:
                if isinstance(key, str):
                    self.seen[key] = None

    def process_packet(self, packet):
        if packet.protocol != "TCP" or not packet.is_syn or packet.dst_port is None:
            return None
        if packet.dst_port in self.allowed or packet.dst_ip is None:
            return None
        key = pair_key(packet.dst_ip, packet.dst_port)
        if key in self.seen:
            return None
        self.seen[key] = None
        while len(self.seen) > self.max_pairs:
            del self.seen[next(iter(self.seen))]
        return [
            PluginEvent(
                "new_port",
                packet.src_ip,
                f"first connection attempt seen to port {packet.dst_port} on this host",
                destination_ip=packet.dst_ip,
                destination_port=packet.dst_port,
            )
        ]

    def teardown(self):
        if self.ctx.state is None:
            return
        try:
            self.ctx.state.set(STATE_KEY, list(self.seen))
        except ValueError as exc:
            self.ctx.logger.warning("rare_port_watch could not keep its seen pairs: %s", exc)

    def selftest(self):
        if parse_max_pairs(None) != DEFAULT_MAX_PAIRS or 443 not in parse_allowed_ports(None):
            raise AssertionError("defaults changed")
        for bad in (0, MAX_PAIRS_LIMIT + 1, "10", True):
            try:
                parse_max_pairs(bad)
            except ValueError:
                continue
            raise AssertionError(f"accepted bad max_pairs {bad!r}")
