"""Custom detector plugins -- see docs/plugins.md and docs/plugin-design.md.

Plugins are trusted Python code that runs inside NetSentry with its full
privileges; nothing here is a sandbox. Only plugins the administrator
names in plugins.load are ever imported, from plugins.directory only.

src/plugins/api.py is the one stable module plugins import. Everything
else in this package is NetSentry's side: name and path checks, hashing,
the loader, event validation, budgets and the host the engine calls.
Importing this package imports nothing else, so with plugins disabled
none of it is loaded by the capture path.
"""
