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
- **Incidents travel beside events.** With incidents on, a tick also reads
  the incidents whose `revision` is above the last one sent. Every write to
  an incident raises that number, so changes made by another process are
  found without a second channel. Each poll sends an incident at most once,
  in its latest state, and at most a fixed number of them; the rest follow
  on the next tick. The frames carry no `id:`, so they never move a
  client's event cursor, and they aren't replayed: every frame carries the
  complete counts, so a missed one is made up for by the next.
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

## Frame format

Every frame is built by `src/live_stream/serializer.py` from a fixed list of
field names. Values are never concatenated from event text:

- `data:` is always one `json.dumps(..., ensure_ascii=True)` line, the same
  escaping the JSON API uses, so newlines, `\r`, U+2028/U+2029 and every
  other control or non-ASCII character in event text become `\n`-style
  escapes. A DNS name or certificate field that contains `\n\ndata: ...` or
  `id: 999` is just characters inside a JSON string.
- `id:` is an integer, and `event:` is one of the fixed names `hello`,
  `event`, `summary`, `dropped` and `auth`. Both are still stripped of
  CR, LF and NUL before they are written, so no value can start a new field
  or frame.
- The event payload is `Event.to_dict()` plus `threat_intel`, exactly the
  fields of `/api/events`. Nothing else from the database (users, webhook
  URLs, API keys, password hashes) is ever read by the stream.
- Heartbeats are SSE comments (`: keep-alive`), which `EventSource` ignores.
- The first frame carries `retry:`, the reconnect delay the browser should
  use.

## Security

- **Same rules as the other API endpoints.** `/api/stream` and
  `/api/stream/status` use `@login_required`: with `auth.enabled` a signed-in
  viewer or admin is needed and a request without a session gets the usual
  `401` JSON; with auth off they behave like the other endpoints (legacy
  Basic Auth still applies if configured) and log nothing extra.
- **Read-only.** The stream is a `GET` with no parameters that change
  anything. Blocking, unblocking and every other change stay on their
  existing CSRF-protected admin endpoints.
- **No tokens in URLs.** The stream is authenticated by the session cookie
  only. The one query parameter, `last_event_id`, is a number.
- **Origin check.** Browsers send an `Origin` header on cross-origin
  `EventSource` requests. When one is present, its host and port must match
  the request's `Host`, otherwise the request is refused with `403`, so a
  page on another site cannot hold a stream open through a signed-in
  browser (it could not read it anyway without CORS headers, which the
  dashboard never sends).
- **Connection limits.** `max_clients`, `max_clients_per_user` and
  `max_clients_per_ip` are enforced with thread-safe counters before a
  stream starts; a refused request gets `429` with `Retry-After`. Counters
  are released on every way a stream can end. The client address is
  `request.remote_addr`, as everywhere else in the dashboard; NetSentry has
  no trusted-proxy setting, so `X-Forwarded-For` is ignored. Behind a
  reverse proxy every client therefore shares the proxy's address and
  `max_clients_per_ip` applies to all of them together.
- **Untrusted text in the browser.** The Live panel builds its rows with
  `document.createElement` and `textContent` only: no `innerHTML`,
  `insertAdjacentHTML` or inline handlers, and event data never becomes a
  URL, an attribute or CSS. Colours come from lookups in fixed maps keyed by
  event type and severity.

## Session enforcement on open streams

A stream can stay open for hours, longer than a login session may live. With
`auth.enabled`, each stream remembers its session (user id and sign-in
time) and closes itself with a final `auth` frame, then ends, when:

| Reason | Checked |
|---|---|
| `expired`: the session is older than `auth.session_lifetime_minutes` | every `session_recheck_seconds` |
| `idle`: no request from that session for `auth.idle_timeout_minutes` | every `session_recheck_seconds` |
| `disabled` / `deleted`: the account was disabled or deleted | every `session_recheck_seconds` (one user lookup) |
| `logged_out`: the session signed out (`POST /logout`) | immediately |

Heartbeats and the stream itself are not user activity: opening
`/api/stream` does not refresh the session's idle timer, and an open stream
never extends it. Every other dashboard request from the same session does,
exactly as before 3.5.0, and the stream learns about it through an
in-memory activity record that the request hooks update. The dashboard
reacts to an `auth` frame by closing the stream and going to the sign-in
page. A browser that reconnects anyway gets `401`, because the same checks
run for every request.

Logout is per session: signing out in one browser closes that browser's
streams (all its tabs share the cookie) but not streams of the same user in
another browser.
