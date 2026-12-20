"""telnet_watch: reports connection attempts to Telnet ports.

Telnet sends passwords in clear text, and on most networks nothing should
be listening on it at all; an attempt is either a forgotten device or
someone scanning for one. Copy this file into your plugins directory and
enable it in config.yaml:

    plugins:
      enabled: true
      load:
        - name: telnet_watch
          config:
            ports: [23, 2323]   # optional; these are the defaults

Each attempt is a TCP SYN to one of the ports. NetSentry's per-plugin
cooldown keeps one busy scanner from flooding the event list.
"""

from src.plugins.api import BasePlugin, PluginEvent, PluginInfo

DEFAULT_PORTS = (23, 2323)
MAX_PORTS = 64


def parse_ports(value):
    """The configured port list as a frozenset. Raises ValueError for
    anything that isn't a list of 1 to MAX_PORTS ports (1-65535)."""
    if value is None:
        return frozenset(DEFAULT_PORTS)
    if not isinstance(value, (list, tuple)) or not 1 <= len(value) <= MAX_PORTS:
        raise ValueError(f"ports must be a list of 1 to {MAX_PORTS} port numbers")
    ports = set()
    for port in value:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError(f"invalid port {port!r}: use whole numbers from 1 to 65535")
        ports.add(port)
    return frozenset(ports)


class TelnetWatch(BasePlugin):
    info = PluginInfo(
        name="telnet_watch",
        version="1.0.0",
        api_version=1,
        description="Reports connection attempts to Telnet ports.",
        author="NetSentry examples",
        event_types={
            "telnet_attempt": {
                "label": "Telnet connection attempt",
                "default_severity": "medium",
                "description": "A TCP connection attempt to a configured Telnet port.",
            },
        },
    )

    def setup(self, ctx):
        super().setup(ctx)
        self.ports = parse_ports(ctx.settings.get("ports"))

    def process_packet(self, packet):
        if packet.protocol != "TCP" or not packet.is_syn or packet.dst_port not in self.ports:
            return None
        return [
            PluginEvent(
                "telnet_attempt",
                packet.src_ip,
                f"TCP connection attempt to Telnet port {packet.dst_port}",
                destination_ip=packet.dst_ip,
                destination_port=packet.dst_port,
            )
        ]

    def selftest(self):
        if parse_ports(None) != frozenset(DEFAULT_PORTS):
            raise AssertionError("default ports changed")
        for bad in ([], [0], [70000], ["23"], [True], "23"):
            try:
                parse_ports(bad)
            except ValueError:
                continue
            raise AssertionError(f"accepted bad ports {bad!r}")
