"""The skeleton --new-plugin writes: a plugin that loads, passes
--check-plugins and never reports anything until it is edited."""

from __future__ import annotations

PLUGIN_TEMPLATE = '''"""{name}: a NetSentry detector plugin.

Plugins are trusted code: NetSentry runs this file with its own
privileges. Keep it small, readable and free of network access,
subprocesses, threads and blocking calls -- see docs/plugins.md.

Workflow:
    python main.py --check-plugins          # load and test it
    python main.py --plugins-hash {name}    # its SHA-256 pin for config.yaml
"""

from src.plugins.api import BasePlugin, PluginEvent, PluginInfo


class {class_name}(BasePlugin):
    info = PluginInfo(
        name="{name}",
        version="0.1.0",
        api_version=1,
        description="Describe what this plugin detects.",
        author="",
        # every event type this plugin may report; NetSentry stores them as
        # plugin_{name}_<type>
        event_types={{
            "example": {{
                "label": "Example finding",
                "default_severity": "low",
                "description": "Describe when this event is raised.",
            }},
        }},
    )

    def setup(self, ctx):
        super().setup(ctx)
        # your settings: the `config` mapping of this plugin's entry in
        # config.yaml (a private copy)
        self.ports = set(ctx.settings.get("ports", []))

    def process_packet(self, packet):
        # packet is a read-only PacketView: packet.src_ip, packet.dst_port,
        # packet.tcp_flags, packet.is_syn, packet.dns_qname, ... Every text
        # field comes from the network: treat it as untrusted.
        #
        # Example (disabled): report connection attempts to the configured ports.
        # if packet.is_syn and packet.dst_port in self.ports:
        #     return [PluginEvent("example", packet.src_ip,
        #                         f"connection attempt to port {{packet.dst_port}}",
        #                         destination_ip=packet.dst_ip, destination_port=packet.dst_port)]
        return None

    def selftest(self):
        # run by --check-plugins: raise if something is wrong
        assert isinstance(self.ports, set)
'''


def render(name: str) -> str:
    """The skeleton for plugin `name` (already validated)."""
    class_name = "".join(part.capitalize() for part in name.split("_") if part) or "Plugin"
    return PLUGIN_TEMPLATE.format(name=name, class_name=class_name)
