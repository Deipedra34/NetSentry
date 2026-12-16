"""The dashboard's live event stream: new events pushed to open dashboards
over Server-Sent Events (/api/stream in src/web.py).

One shared poller thread per web process reads new events from the
database and fans them out to a bounded queue per connected client, with
per-client rate limiting and burst summaries. Reading from the database
(rather than from in-memory signals) is what lets the stream work when the
dashboard runs in its own process (--web-only). See
docs/live-stream-design.md for the design and README.md "Live Event Stream"
for the settings.
"""
