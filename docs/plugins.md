# Writing NetSentry plugins

A plugin is a small Python detector that NetSentry runs on every captured
packet, next to its built-in detectors. Its findings become ordinary
NetSentry events: stored in the database, shown on the dashboard, charts
and live stream, included in reports and forwarded to SIEM destinations.

**Plugins are trusted code.** NetSentry imports them into its own process
and runs them with its own privileges, usually root or administrator,
because packet capture needs it. They are not sandboxed. A plugin can do
anything NetSentry can. Load only code you have read, and pin it to a hash.
The reasons and the full threat model are in
[plugin-design.md](plugin-design.md).

Contents:

- [Quick start](#quick-start)
- [Lifecycle](#lifecycle)
- [API reference](#api-reference)
- [Rules for plugins](#rules-for-plugins)
- [Event naming](#event-naming)
- [Criticality and automatic blocking](#criticality-and-automatic-blocking)
- [Hash pinning](#hash-pinning)
- [Testing](#testing)
- [Debugging](#debugging)
- [Docker](#docker)
- [Limitations](#limitations)

## Quick start

1. Create a skeleton. This writes `plugins/port_watch.py` and never
   overwrites an existing file:

   ```
   python main.py --new-plugin port_watch
   ```

2. Edit `process_packet()` so it returns the events you want. The
   examples in [examples/plugins/](../examples/plugins/) are complete,
   tested plugins to copy from.

3. Enable it in `config.yaml`:

   ```yaml
   plugins:
     enabled: true
     directory: plugins/
     load:
       - name: port_watch
         config:
           ports: [4444, 5555]
   ```

4. Check it. This loads every configured plugin with all the startup
   checks, runs its `selftest()`, feeds it synthetic packets and prints
   PASS or FAIL:

   ```
   python main.py --check-plugins
   ```

5. Pin it, then restart NetSentry:

   ```
   python main.py --plugins-hash port_watch
   ```

   Copy the printed `sha256:` line into the plugin's `load` entry.

`python main.py --list-plugins` shows what is configured, what loads, and
any plugin files in the directory that are not listed in `plugins.load`.
Files that are not listed are never imported.

## Lifecycle

```
NetSentry starts
  '-- for each entry of plugins.load, in order:
        name check -> path and permission checks -> read bytes -> hash pin
        -> import from those bytes -> API version -> info and event types
        -> plugin.setup(ctx)                       (failure: plugin not loaded)
capture runs
  '-- for each packet:
        built-in detectors
        plugin.on_tick(now)        about once per second, only while packets arrive
        plugin.process_packet(view) -> events -> validated -> stored
NetSentry stops
  '-- plugin.teardown() -> plugin state saved to data/plugins/<name>/state.json
```

A plugin that fails any step before `setup()` returns is logged and
skipped, and NetSentry starts without it. A plugin that misbehaves while
running is disabled for the rest of the run (see
[Rules for plugins](#rules-for-plugins)). There is no hot reload: changes
take effect at the next start.

## API reference

Everything a plugin may use is in `src/plugins/api.py`. Import from there
only:

```python
from src.plugins.api import BasePlugin, PluginEvent, PluginInfo
```

### `PluginInfo`

The class attribute `info` describes the plugin:

| Field | Meaning |
|---|---|
| `name` | Must equal the file or folder name. 3 to 32 characters: a lower-case letter, then lower-case letters, digits or underscores. |
| `version` | Free text, up to 32 characters. |
| `api_version` | The API the plugin was written for. Currently `1`; any other value is refused. |
| `description`, `author` | Shown by `--list-plugins`, `/api/plugins` and the dashboard. Up to 300 and 100 characters. |
| `event_types` | Every event type the plugin may report, 1 to 32 of them: `{short_type: {"label": ..., "default_severity": ..., "description": ...}}`. |

Each event type needs a `label` (up to 64 characters, shown on the
dashboard and in reports) and a `default_severity` (`low`, `medium`,
`high` or `critical`). The `description` is optional. So is `stage`,
the type's step in an incident (see [incidents.md](incidents.md)): one
of `reconnaissance`, `credential_access`, `command_and_control`,
`exfiltration`, `network_manipulation`, `impact`, `anomaly` or `other`.
Without it the type's events count as `other`; any other value fails the
plugin's load.

### `BasePlugin`

Subclass it once per plugin module. A plugin package (a folder with
`__init__.py`) also defines exactly one subclass, in the package or one of
its modules.

| Method | When it runs |
|---|---|
| `setup(self, ctx)` | Once at startup. Call `super().setup(ctx)`, which stores `self.ctx`. Raise to refuse to load, for example on a bad setting. |
| `process_packet(self, packet)` | For every packet. Return `None` or a list (or any iterable) of `PluginEvent`. Required. |
| `on_tick(self, now)` | About once a second while packets arrive, with the packet's timestamp. Return events like `process_packet`. Optional. |
| `teardown(self)` | Once at shutdown. Optional. |
| `selftest(self)` | Only from `--check-plugins`, after `setup()`. Raise if something is wrong. Optional. |

### `PluginContext` (`self.ctx`)

| Attribute | What it is |
|---|---|
| `name` | The plugin's name. |
| `settings` | A private deep copy of the `config` mapping of the plugin's `load` entry. Nothing else from `config.yaml` is passed. |
| `logger` | A `logging.Logger` named `netsentry.plugin.<name>`. |
| `monotonic` | A monotonic clock function, in seconds. |
| `addresses` | NetSentry's address helpers: `parse`, `classify`, `is_private` and `aggregate`. |
| `state` | A small persistent key-value store (see below), or `None` when there is no state folder (for example under `--check-plugins`). |

The context does not include the database, the configuration, the
notifier, the blocker, the dashboard or the sniffer, and there is no API
to reach them. Of course, trusted code that imports NetSentry modules
directly can reach anything. The API simply doesn't offer it.

### `PacketView`

A read-only snapshot of one packet: the same fields as
`src/packet_info.py`'s `PacketInfo`, for example `timestamp`, `src_ip`,
`dst_ip`, `protocol`, `src_port`, `dst_port`, `tcp_flags`, `dns_qname`,
`tls_ja3`, `ip_version` and the IPv6 and NDP fields. `packet.is_syn` is
true for a connection attempt (SYN without ACK). Assigning to a field
raises an error, and the sequence fields are tuples. The view holds
headers and parsed fields only: no Scapy object, no payload bytes.

**Every text field comes from the network. Treat it as hostile input.**

### `PluginEvent`

```python
PluginEvent(event_type, source_ip, details,
            destination_ip=None, destination_port=None, severity=None)
```

- `event_type` is one of your declared short types.
- `source_ip` and `destination_ip` must be valid IPv4 or IPv6 addresses.
- `details` is a string.
- `severity` overrides the declared default for this one event. It only
  matters for critical plugins (see below).

### `PluginState`

`ctx.state` keeps JSON values across restarts in
`data/plugins/<name>/state.json`:

- `get(key, default)` returns a fresh copy.
- `set(key, value)` raises `ValueError` for values JSON can't hold, and
  when the store would grow past 256 KiB.
- You can also `delete(key)` and list `keys()`.

The store is written atomically after `teardown()`, readable only by
NetSentry's user. Keep what you store bounded:
[rare_port_watch](../examples/plugins/rare_port_watch.py) shows a
capped store.

## Rules for plugins

`process_packet()` runs in the packet processing thread, for every packet.
A slow plugin slows NetSentry down. A plugin that hangs stops packet
processing. So a plugin:

- does no network access, starts no subprocesses or threads, and makes
  no blocking calls (no `sleep`, no DNS lookups, no HTTP);
- reads and writes no files, other than through `ctx.state`;
- keeps every collection it grows bounded, with a cap and eviction;
- validates its own `settings` in `setup()` and raises `ValueError` with a
  clear message;
- treats every packet field as hostile input, and never `eval`s,
  formats into code or shells out with it;
- returns at most a handful of events per packet.

NetSentry enforces what it can:

| Guard | Default | What happens |
|---|---|---|
| Exceptions | `max_errors: 10` in `error_window_seconds: 300` | Each exception is logged (a one-line warning, traceback at debug level). More than `max_errors` in the window disables the plugin for the run. |
| Time budget | `max_avg_ms_per_packet: 1.0` | Measured over windows of 1,000 calls. A plugin that is slower on average is disabled for the run. |
| Events per call | 100 | The extra events are dropped and counted. |
| Rate limit | `plugins.max_events_per_second: 50` | Per plugin. The excess is dropped and counted. |
| Cooldown | `plugins.default_cooldown_seconds: 60` | One event per plugin, type and source in that time. Public IPv6 sources count under their aggregation prefix. |
| Whitelist | `whitelist` | Events from whitelisted sources are dropped. |

The three per-plugin values go on the plugin's `load` entry. A disabled
plugin gets no more packets until NetSentry restarts. Its status and
reason are shown by `/api/plugins` and the dashboard's Plugins panel,
where an admin can also disable a running plugin by hand.

## Event naming

A declared short type `login_burst` of plugin `acme_watch` is stored as
`plugin_acme_watch_login_burst`. Short types are 1 to 32 characters: a
lower-case letter, then lower-case letters, digits or underscores. The
full name must fit in 64 characters. Built-in types are upper case, so a
plugin can never report or impersonate a built-in event. Undeclared types
are rejected.

What NetSentry does to every event:

- It parses the addresses. An invalid source drops the event and counts
  as a plugin error, and zone ids such as `fe80::1%eth0` are refused.
- It removes control characters and line breaks from `details` and cuts
  it to 500 characters.
- It replaces a severity that is off the scale with the type's default.

The dashboard, reports and SIEM records show the type's `label`. Each
type gets a colour from a fixed palette, derived from its name.

## Criticality and automatic blocking

Plugin events are **not critical** by default:

- They are stored, shown, reported and forwarded to SIEM destinations
  with severity `low`.
- They get no notifications, no PCAP export, no threat intelligence
  lookups and no automatic blocking.
- Declaring `default_severity: critical` changes none of this.

Two opt-ins on the `load` entry change that. Both are off by default:

```yaml
- name: acme_watch
  sha256: "..."
  treat_as_critical: true    # notifications, PCAP export, threat intel, real SIEM severity
  allow_auto_block: true     # events may reach auto_block
```

- `treat_as_critical` makes the plugin's events behave like built-in
  critical events. Notifications and SIEM records use the event's own
  severity, or the type's default.
- `allow_auto_block` lets events reach the auto-blocker, which still
  compares their severity with `auto_block.min_severity`. The never-block
  rules still apply to plugin events with no exception: the whitelist,
  private and local addresses, and this machine's own addresses and
  gateway.

Turn these on only for a plugin you trust not to produce false positives
under hostile traffic. An attacker can usually choose what packets your
plugin sees.

## Hash pinning

`python main.py --plugins-hash <name>` prints the SHA-256 of a plugin:

- for a single file, the SHA-256 of the file;
- for a package, a hash over every `.py` file in it, sorted, each framed
  with its relative path and length.

Put it in the `sha256` field of the `load` entry. At startup NetSentry
reads the plugin's bytes once, hashes them, compares them with the pin in
constant time, and imports **those same bytes**. A file changed after the
check is never what runs.

- An unpinned plugin still loads, with a warning that gives its hash.
- `plugins.require_hash: true` refuses every unpinned plugin. Use it in
  production.
- A pin protects against a plugin that changed since you reviewed it. It
  does not protect against a plugin that was malicious when you pinned it.

The startup checks also refuse:

- a plugin directory that is NetSentry's working directory;
- a symlink, and a file outside the directory;
- on Linux and macOS, a plugin directory or file not owned by
  NetSentry's user or root, or writable by group or others;
- a single file over 1 MiB, and a package of more than 200 files.

## Testing

`src/plugin_testing.py` runs a plugin without Scapy, root or real
traffic:

```python
from src.plugin_testing import make_packet, run_plugin

def test_reports_telnet():
    events = run_plugin(TelnetWatch(), [make_packet(dst_port=23)], settings={"ports": [23]})
    assert [e.event_type for e in events] == ["telnet_attempt"]
```

- `make_packet(**fields)` builds a `PacketView`: a TCP SYN from
  198.51.100.20 to 192.0.2.10:80, with any field you pass overridden.
  Unknown field names raise `TypeError`.
- `run_plugin(plugin, packets, settings=None, state_dir=None, start=..., step=1.0)`
  runs `setup()`, every packet, `on_tick()` once per simulated second and
  `teardown()`. Packet *i* gets the timestamp `start + i * step`, and
  `ctx.monotonic` follows it.
- It returns the events after NetSentry's own validation, with short
  types. An event NetSentry would drop raises `AssertionError` with the
  reason.

The tests of the two examples
(`tests/test_example_telnet_watch.py` and
`tests/test_example_rare_port_watch.py`) show both styles:

- the helper, for behaviour;
- the real loader, for loading from a copy of the file the way NetSentry
  does.

## Debugging

- `python main.py --check-plugins` is the fastest loop. It needs no
  capture privileges and prints why a plugin failed: the check that
  refused it, the exception from `setup()` or `selftest()`, or the errors
  it raised on the synthetic packets.
- Run NetSentry with `logging.level: DEBUG` to get full tracebacks.
  Without it, plugin exceptions are logged as one rate-limited line.
- Log from your plugin with `self.ctx.logger`. Never use `print`.
- `/api/plugins` and the dashboard's Plugins panel show each plugin's
  status, reason, events emitted and dropped, errors and average time per
  packet. They never show paths, settings or tracebacks.

## Docker

Plugins are never baked into the image. Mount them read-only:

- Uncomment the `./plugins:/app/plugins:ro` line in `docker-compose.yml`.
- The plugin directory and files on the host must be owned by root or by
  the container's `netsentry` user (uid 1000), and must not be writable
  by group or others. Otherwise the permission checks refuse them.
- Plugin state lives in `data/plugins/`, inside the existing `data`
  volume.

## Limitations

- **Hangs can't be interrupted.** Python can't stop a call that never
  returns. A plugin with an infinite loop or a blocking call stops packet
  processing. The time budget catches slowness, not hangs.
- **Nothing enforces the rules.** A plugin can allocate unbounded memory,
  open sockets or start threads. The rules above forbid it.
- **Windows:** the ownership and permission checks are skipped, because
  POSIX mode bits don't describe Windows ACLs. Protect the plugin
  directory with NTFS permissions yourself.
- **`on_tick` depends on traffic.** It is driven by packet arrival, like
  NetSentry's other periodic work, so it pauses while no packets arrive.
- **The desktop app doesn't load plugins.** Only `main.py` does: the
  command line, the dashboard and Docker.
- **Plugins are disabled by default.** `plugins.enabled: false` loads
  nothing and imports no plugin code at all.
