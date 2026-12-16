# Live event stream: design

How the dashboard's live event stream (`/api/stream`, added in 3.5.0) works
and why it is built this way. The user-facing description and the settings
are in README.md "Live Event Stream"; this document is for people changing
the code in `src/live_stream/` and the `/api/stream` routes in `src/web.py`.

## Goals and constraints

- New events show up in an open dashboard within about a second, without
  the page re-fetching the whole events table.
- It works when the dashboard runs in a different process from capture
  (`python main.py --web-only` next to a capture-only `python main.py`, or
  two containers sharing `data/`), so it cannot rely on in-memory signals
  from the detection engine.
- No new dependencies: Flask streaming responses and the standard library
  only. No WebSocket library, no message broker.
- A flood (thousands of events per second) must not overwhelm the browser,
  the server or the database, and a slow client must never slow down the
  others.

## Why Server-Sent Events

The data only flows one way, from the server to the browser. Server-Sent
Events (SSE) are plain HTTP: a `GET` whose response never ends and carries
`text/event-stream` frames. The browser's `EventSource` reconnects on its
own, sends the id of the last frame it received back in a `Last-Event-ID`
header, and honours a `retry:` hint. Login cookies, the existing auth
decorators and the security headers all apply unchanged, and nothing in the
dashboard can write through the stream. WebSockets would need a library
(or a hand-written protocol implementation) and give nothing the dashboard
needs.

## How the web server is started

| Entry point | Server | Threads |
|---|---|---|
| `python main.py --web` | Flask's built-in Werkzeug server, on a daemon thread next to capture | `threaded=True` |
| `python main.py --web-only` | the same server, in the main thread | `threaded=True` |
| `python desktop_app.py` | the same server on a loopback port, loaded into a pywebview window | `threaded=True` |
| Docker image | `main.py --web` (or `--web-only`), as above | `threaded=True` |

An SSE response holds its connection (and, with Werkzeug, its thread) open
for as long as the tab is open. On a single-threaded server one open
dashboard would freeze every other request, so every entry point passes
`threaded=True` explicitly. Flask has defaulted to it since 1.0, but the
stream depends on it, so it is spelled out rather than inherited. Werkzeug's
threaded server uses HTTP/1.1 with chunked transfer encoding and flushes
every chunk the application yields, so each frame reaches the client right
away.

Running NetSentry's app under another WSGI server is not something the
project ships, but anyone who does must use a threaded or asynchronous
worker (for example gunicorn's `gthread`); a synchronous worker would be
tied up by the first stream.

## Threading model

```
capture process (or thread)            web process
---------------------------            -------------------------------------------
DetectionEngine --INSERT--> SQLite <-- SharedPoller thread (one per web process)
                            events          |  1 short read-only query per tick
                                            v
                                    SubscriberRegistry
                                    /        |        \
                              Subscriber  Subscriber  Subscriber   (bounded queues,
                                  |           |           |         rate limiters)
                              request     request     request      (one Werkzeug thread
                              thread      thread      thread        per open stream)
                                  |           |           |
                               browser     browser     browser
```

- **One shared poller per web process.** A daemon thread wakes every
  `poll_interval_ms`, reads the events with an id greater than the last id
  it has seen (at most `batch_size` of them), and hands them to every
  subscriber. The number of database queries depends only on the poll
  interval, never on how many clients are connected. The poller starts when
  the first client connects and stops after the last one leaves, so an idle
  dashboard costs nothing.
- **One request thread per open stream.** Each thread waits on its own
  subscriber queue (a condition variable, not a sleep loop), writes the
  frames it finds, writes a heartbeat comment when the stream has been quiet
  for `heartbeat_seconds`, and re-checks the login session every
  `session_recheck_seconds`.
- **Bounded per-client queues.** The poller never blocks on a client: it
  appends to the client's queue and moves on. A full queue drops its oldest
  entries; the client is told once, with a single `dropped` notice, how many
  it missed. Memory per client is capped by `client_queue_size`.
- **Rate limiting at fan-out.** Each subscriber has a limiter that lets at
  most `max_events_per_second` events through per one-second window and
  counts the rest by event type. When the window ends, the counts go out as
  one `summary` frame. So a flood costs each client at most
  `max_events_per_second` frames plus one summary per second, however many
  events the engine writes.
- **Cleanup.** A subscriber is unregistered, and its connection-limit slot
  released, from the stream generator's `finally` block and from the
  response's `call_on_close` callback. Either one is enough; both are
  idempotent. That covers a client disconnecting (the next write fails), a
  generator closed before it ever ran, an exception while streaming, and
  server shutdown, which closes every subscriber and stops the poller.

## Why the stream reads from the database

The engine and the dashboard may live in different processes, and the
database is the only thing they share, so the database is the source of
truth for the stream as well:

- The cursor is the `id` column of the `events` table (`INTEGER PRIMARY KEY
  AUTOINCREMENT`, so ids only grow). The id is also each frame's SSE `id:`,
  which makes `Last-Event-ID` resume exact: the server replays events with a
  greater id, so there are no gaps and no duplicates.
- The poller opens a short-lived **read-only** connection for each tick
  (`mode=ro`, with a busy timeout) and closes it again, so it never holds a
  lock between ticks and never changes how the capture side writes. If the
  database is locked anyway, the tick is skipped and retried on the next
  one; the poller does not crash. It checks once whether the database is in
  WAL mode (reported by `/api/stream/status`) but never switches it.
- One SQL statement per tick returns both the new rows (joined with the
  threat intel cache, so each event carries the same `threat_intel` field as
  `/api/events`) and the current maximum id. If the maximum id is lower than
  the cursor, the database was reset or restored from a backup: the poller
  resynchronizes to the new maximum and tells every client with a `hello`
  frame marked `resync`.
- If the poller falls behind (a full batch and more rows waiting), it sends
  the batch and summarizes the rest by type with one extra aggregate query,
  then jumps the cursor to the maximum id. The browser cannot show more than
  `max_events_per_second` per second anyway.
- An in-process wake-up signal from the engine would cut latency below the
  poll interval when capture and dashboard share a process, but it is not
  needed for correctness and is not used.

The trade-off: latency is about one poll interval, and the database does
one small query per tick while at least one dashboard is open. Enrichment
that the engine adds just after writing an event (GeoIP, threat intel) can
be missing from the live row if the poller reads the row in between; the
events table and the next page load show the enriched text.

## Resume, replay and resync

- A client with no `Last-Event-ID` gets the newest `replay_on_connect`
  events first, then live events.
- A client that reconnects with `Last-Event-ID: N` (the browser's own
  reconnect) or `?last_event_id=N` (the dashboard reopening a stream it
  closed itself, for example after the tab was hidden; `EventSource` cannot
  set headers) gets the events after `N` up to the poller's cursor, then
  live events. If more than `client_queue_size` events are missing, the
  oldest ones are summarized in one `summary` frame and only the newest are
  replayed.
- Replay and registration happen under the poller's lock, so an event is
  delivered either by the replay or by the poller, never by both and never
  by neither.
- An id greater than the database's current maximum means the database was
  reset: the client is resynced from the current maximum and told so.
- Summary frames carry the highest id they cover, so a reconnect after a
  summary does not replay the suppressed events. `hello`, `dropped` and
  `auth` frames carry no id and do not move the browser's cursor.
