"""Incident correlation: groups related events into incidents.

See docs/incidents-design.md for the model and docs/incidents.md for how
to use it. Submodules are imported directly (src.incidents.stages, ...);
this package itself imports nothing, so src/config.py can use the stage
table without pulling in the rest.
"""
