# Plugin system design

This document describes how NetSentry loads and runs custom detector
plugins, what the design protects against, and what it cannot. It was
written before the loader, and every part of `src/plugins/` follows it.
The authoring guide and API reference are in [plugins.md](plugins.md).

## Goal

Administrators can add their own detectors as small Python files. A plugin
sees a read-only copy of each captured packet and may report events. Those
events go through the same pipeline as the built-in detectors: the
database, the dashboard and its charts, the live stream, reports and SIEM
forwarding. With explicit opt-ins they can also reach notifications, PCAP
export, threat intelligence and automatic blocking.

Plugins are off by default. When `plugins.enabled` is false, nothing in
`src/plugins/` is imported by the capture path and NetSentry behaves
exactly as it did before plugins existed.

## Threat model

### What a plugin is

A plugin is arbitrary Python code, executed in the NetSentry process with
NetSentry's full privileges. Packet capture usually needs root or
administrator rights, or at least `CAP_NET_RAW`/`CAP_NET_ADMIN`, so a
plugin usually has them too. A plugin can read every file NetSentry can
read, including `config.yaml` with its webhook URLs, API keys and
passwords, the session signing key and the database. It can open network
connections, start processes and change the firewall.

**Python cannot sandbox in-process code.** Restricted builtins, audit
hooks, import blockers and attribute hiding are all known to be
bypassable from inside the same interpreter: any function object reaches
its module's globals, any object reaches its class and from there
`object.__subclasses__()`. NetSentry therefore does not claim, imitate or
attempt a sandbox. Anything that looks like one would give false
confidence.

### The security model

The security model is administrative control over which code runs:

1. **Allowlist only.** A plugin is imported only if the administrator
   names it in `plugins.load` in `config.yaml`. Files in the plugin
   directory that are not listed are never imported, not even to read
   their metadata. There is no auto-discovery, no entry-point loading, no
   loading from the working directory or `sys.path`, no loading from
   arbitrary paths in the configuration, no loading from the dashboard and
   no network loading.
2. **One directory, controlled by the administrator.** Plugins are loaded
   only from `plugins.directory`. On POSIX systems NetSentry refuses to
   load from a directory that is not owned by the current user or root, or
   that is group- or world-writable. It also refuses plugin files and
   package folders that are group- or world-writable. On Windows these
   permission checks are skipped (see "Limitations").
3. **Strict names and paths.** A name must match `^[a-z][a-z0-9_]{2,31}$`
   and must not be a reserved Windows device name. The resolved path must
   lie strictly inside the plugin directory. Symlinked plugin files, and
   symlinks pointing outside the directory, are refused.
4. **Optional hash pinning.** An entry may carry the SHA-256 of the
   plugin's code. With `plugins.require_hash: true`, unpinned plugins are
   refused. The loader reads the code once, verifies the hash on those
   bytes and compiles exactly those bytes, so the file cannot be swapped
   between the check and the import.
5. **Visibility.** At startup NetSentry logs one prominent warning that
   plugins run with its privileges, naming the current user. It logs each
   plugin's name, version, file hash and whether it is pinned, and logs a
   separate warning for each unpinned plugin.

The model assumes the administrator reviews a plugin before listing it,
exactly as they would review any other code they run as root.

### Trust boundaries

| Boundary | Trusted side | Untrusted side | What crosses it |
|---|---|---|---|
| Configuration | The administrator, `config.yaml` | Everything else | Which plugins to load, their pins, their settings and opt-ins |
| Plugin directory | Its owner (the administrator) | Other local users | Plugin code, only if the permission checks pass |
| Plugin API | The engine | Plugin code | Read-only packet views in, `PluginEvent` objects out |
| Network traffic | Nobody | Everyone | Packet fields, which plugins must treat as untrusted text |
| Dashboard | Signed-in admins | Viewers, anonymous users | Read-only status, and one admin action: disable for this run |

The plugin API boundary deserves a note. It is **not a security
boundary**, because the plugin runs in the same process. It is a
correctness and safety boundary for well-meaning plugins: it keeps their
bugs from corrupting shared state, breaking packet processing or
injecting markup into other components. Every value a plugin returns is
validated as if it were hostile, because plugin events often carry text
copied from packets, which an attacker controls.

### What the plugin is given

A plugin receives only what the API defines:

- an immutable `PacketView` per packet (headers and parsed fields, never a
  Scapy object, never payload bytes)
- a `PluginContext` with a deep copy of its own `config` entry, a logger
  named `netsentry.plugin.<name>`, a monotonic clock, the address helper
  functions and an optional small key-value state store under
  `data/plugins/<name>/`

It is never given the main configuration, the engine, the database, API
keys, webhook URLs, SIEM or threat intelligence credentials, session
secrets or the firewall code, nor any object from which those can be
reached through attributes. A hostile plugin can still import NetSentry
modules or walk the interpreter's globals. Python cannot prevent that,
which is exactly why the allowlist, the directory rules and hash pinning
exist.

## Loading

Loading happens once, at startup, for each entry in `plugins.load`, in
order:

1. Validate the name against the regular expression and the reserved
   names.
2. Resolve the plugin directory and check its owner and permissions
   (POSIX). Refuse a directory that is the working directory itself.
3. Find `<name>.py` or the package `<name>/__init__.py`. If both exist,
   refuse (ambiguous). Refuse symlinks and anything whose real path is not
   strictly inside the directory, and check the permissions of every file.
4. Read every file's bytes once. Hash them: a single file is the SHA-256 of
   its bytes. A package is the SHA-256 over the sorted relative paths and
   contents of all its `.py` files (see `src/plugins/hashing.py` for the
   exact framing). Compare with a configured pin using
   `hmac.compare_digest`. Refuse on mismatch, logging the expected and
   actual hash, and refuse unpinned plugins when `require_hash` is on.
5. Compile the verified bytes and execute them as the module
   `netsentry_plugin_<name>`. Packages get their submodules from the same
   verified bytes through a finder that exists only while the package is
   being imported, so every submodule has to be imported at import time.
   `sys.path` is never changed. If the import fails, for any reason
   including `SyntaxError`, `SystemExit` and any other `BaseException`
   except `KeyboardInterrupt`, every module the attempt added to
   `sys.modules` is removed and only that plugin is marked failed.
6. Find the one `BasePlugin` subclass the module defines, check its
   `info` (name, version, API version, event type declarations) and
   register its event types.
7. Instantiate it and call `setup(ctx)`. A plugin whose `setup` raises is
   marked failed and never receives packets.

A plugin that fails at any step is reported with a plain-text reason, in
the log, by `--list-plugins` and `--check-plugins`, and on the dashboard.
The other plugins load normally.

Statuses: **active** (receiving packets), **disabled** (by the circuit
breaker, the time budget or an admin, for the rest of the run),
**failed** (import, validation or `setup` failed) and **refused** (a
policy check said no before any code ran: name, path, permissions or
hash).

## Event flow

```
sniffer -> PacketInfo -> DetectionEngine.handle_packet
             |-- built-in detectors ---------------------------> Event
             '-- PluginHost: PacketView (one per packet, shared)
                   '-- plugin.process_packet -> PluginEvent
                         validate -> namespace -> whitelist -> cooldown -> rate limit
                         '-------------------------------------> Event
Event -> database -> GeoIP -> threat intel* -> log -> SIEM -> notifications* -> PCAP* -> auto-block**
           * only for plugins with treat_as_critical: true
          ** only for plugins with allow_auto_block: true, and the never-block rules still apply
```

The engine, not the plugin, owns everything about an event except its
type, source, details, destination and severity hint:

- **Type namespace.** A declared short type `login_burst` of plugin
  `acme_watch` is stored as `plugin_acme_watch_login_burst`: lower case,
  letters, digits and underscores, at most 64 characters. Built-in types
  are upper case, so a plugin type can never collide with or impersonate
  one. Two plugins whose namespaced types would collide are not both
  loaded. Undeclared types are rejected.
- **Validation.** Addresses are parsed with `ipaddress`; an invalid
  source drops the event and counts a plugin error. Details must be a
  string; control characters and line breaks are removed and the text is
  cut to 500 characters. A severity off the scale (low, medium, high,
  critical) is replaced by the type's declared default.
- **Whitelist.** Events whose source is whitelisted are dropped, like
  everything else in NetSentry.
- **Cooldown.** One event per plugin, event type and source within
  `plugins.default_cooldown_seconds`. Public IPv6 sources count under
  their aggregation prefix (`ipv6.aggregate_prefix_length`), as for the
  built-in detectors. The table is capped at 10,000 keys, oldest dropped
  first.
- **Rate limit.** At most `plugins.max_events_per_second` events per
  plugin per second; the excess is dropped and counted, with a
  rate-limited warning.

### Criticality and automatic blocking

Plugin events are not critical by default. They are written to the
database, shown on the dashboard, charts and live stream, included in
reports and forwarded to SIEM destinations with severity `low`, like the
built-in non-critical `ICMP_OVERSIZED`. A plugin cannot raise its own
importance by declaring `critical`.

`treat_as_critical: true` on a plugin's `load` entry makes its events
eligible for notifications, PCAP export and threat intelligence, and the
SIEM and notifications then use the event's own severity (or the type's
declared default), exactly as for built-in critical events.

`allow_auto_block: true` is a separate gate. Only then may the plugin's
events reach the auto-blocker, which compares their severity with
`auto_block.min_severity`, and the never-block rules (whitelist, private
and local addresses, this machine's own addresses and gateway) still
apply with no exception.

### Untrusted text downstream

Plugin details usually contain packet-derived text. Every consumer already
treats details as untrusted: the dashboard uses `textContent` and Jinja
escaping, the SIEM formatters escape per format (`src/siem/sanitize.py`),
Slack and Teams messages are built from sanitized text
(`src/webhooks/sanitize.py`), the PDF report escapes ReportLab markup, and
the live stream serializes JSON per SSE frame. Plugin labels and
descriptions from `info.event_types` go through the same validation as
details and are only ever shown escaped. Tests feed newlines, SSE-like
lines, CEF extension text and HTML through every path.

## Runtime isolation

"Isolation" here means error isolation, not security isolation.

- Every call into a plugin (`setup`, `process_packet`, `on_tick`,
  `teardown`, `selftest`) is wrapped in `try/except Exception`. The
  traceback is logged at debug level, and a one-line summary at warning
  level, rate-limited per plugin.
- Every call is timed with `time.perf_counter`. If a plugin's average
  over a window of at least 1,000 calls exceeds its
  `max_avg_ms_per_packet`, it is disabled for the rest of the run.
- Circuit breaker: more than `max_errors` exceptions within
  `error_window_seconds` disables the plugin for the run, logs one clear
  message and records the reason. A disabled plugin never receives packets
  again until NetSentry restarts.
- `on_tick(now)` is called about once per second, driven by packet
  arrival like the engine's other periodic work (block expiry, scheduled
  reports). There is no extra timer thread, so ticks pause while no
  packets arrive.
- `teardown` runs at shutdown, wrapped the same way. An exception there
  never blocks shutdown.
- Packets are immutable views, each plugin's settings are a deep copy,
  and the context exposes only the attributes listed above.

### Packet view overhead

`PacketView` is a frozen, slotted dataclass with the same fields as the
`PacketInfo` the sniffer built. It is built once per packet, only when at
least one plugin is active, and shared by all plugins, which is safe
because it is immutable. Its tuple fields stay tuples.

A frozen dataclass's own `__init__` sets each of its 41 fields through a
checked `object.__setattr__`. `PacketView.from_packet` reads all fields
with one `operator.attrgetter` call and fills the slots through their
descriptors instead, which gives the same object. Measured with `timeit`
on an Apple M4 with Python 3.13 (200,000 runs, a typical TCP packet):

| Step | Time per packet |
|---|---|
| Building the sniffer's `PacketInfo` (for comparison) | about 1.5 µs |
| `PacketView` through the frozen `__init__` | about 6.6 µs |
| `PacketView.from_packet` (what the engine uses) | about 2.8 µs |

That is small next to the per-packet cost of Scapy's dissection, and it
is paid once per packet however many plugins run. With plugins disabled
it is not paid at all.

The view carries headers and parsed fields only. `PacketInfo.raw_packet`
(the Scapy object, kept for PCAP export) is never copied, and no payload
bytes are exposed.

## Non-goals

- **A sandbox.** See the threat model. Plugins are trusted code.
- **Loading or managing plugins from the dashboard.** There is deliberately
  no UI and no endpoint to load, enable, upload, edit or install plugins,
  and no endpoint accepts code or paths. The only dashboard action is
  disabling a running plugin for the current run (admins only, CSRF
  protected, audit-logged).
- **Hot reloading.** Changes take effect at the next start.
- **Plugin dependencies or packaging.** No pip installs, no entry points,
  no network fetching. A plugin is a file or a folder of `.py` files.
- **Raw payload access.** Plugins see headers and parsed fields only.
- **Interrupting a hung plugin.** See below.

## Limitations

- A single call that never returns cannot be interrupted in Python. A
  plugin with an infinite loop or a blocking call stalls the packet
  processing thread. The time budget catches slowness, not hangs.
- A plugin can allocate unbounded memory, start threads or open sockets.
  The rules in plugins.md forbid it; nothing enforces it.
- On Windows the ownership and permission checks are skipped, because
  POSIX mode bits do not describe Windows ACLs. Protect the directory with
  NTFS permissions yourself.
- Hash pinning protects against a changed file, not against a malicious
  file that was pinned. Review before pinning.
- `on_tick` depends on packets arriving.
