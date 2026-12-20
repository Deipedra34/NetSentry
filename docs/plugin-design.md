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
