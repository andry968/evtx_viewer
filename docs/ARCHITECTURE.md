# Architecture

One Rust binary serves both the API and a small static HTML/CSS/JS frontend
(`index.html` plus `src/style.css` and `src/app.js`). There is no Python runtime,
no venv, no frontend framework and no UI build step.

```
Browser (index.html + src/style.css + src/app.js)
  │
  ├─ POST /upload ─────────────────────► axum streams the file to
  │                                       /tmp/evtx_uploads, starts a parse task
  │
  ├─ GET  /status/<id> ────────────────► progress, counts, parse issues
  ├─ GET  /summary/<id> ───────────────► totals, level counts, top sources,
  │                                       top event IDs, timeline buckets
  ├─ GET  /events/<id> ────────────────► filtered + paginated events
  ├─ GET  /event_detail/<id>/<record> ─► full event with EventData + raw XML
  ├─ GET  /logon_sessions/<id> ────────► 4624/4634 pairs (cached per session)
  ├─ GET  /export/<id> ────────────────► filtered CSV
  └─ POST /mcp ────────────────────────► read-only MCP server (opt-in, token)
```

## Parsing

`native/src/parse.rs` walks the file with the [`evtx`](https://crates.io/crates/evtx)
crate, one 64 KiB chunk at a time:

- Every record is rendered to XML **once**; the fields the viewer needs are
  extracted with a streaming `quick-xml` reader.
- Record IDs, event ID, level, timestamps, provider, channel, computer, task and
  EventData pairs are kept; the raw XML is not, so a large log does not double in
  memory.
- Each event remembers its chunk and record number. The Details (XML) tab and
  `get_event include_xml` re-read just that chunk and re-render the single record.
- Parse failures are not swallowed: `ParseStats` counts them per chunk and keeps
  up to 200 `{chunk, record_id, kind, message}` samples, exposed through
  `/status` and `get_summary include_health`.

After parsing, `finalize` builds everything the query path needs:

| Structure | Purpose |
|---|---|
| `by_record_id` | `record_id` → index, for detail lookups |
| `time_asc` / `time_desc` | Precomputed orders for the Date column |
| `level_asc` / `level_desc` | Precomputed orders for the Level column |
| `ts_values` | Sorted timestamps, so a range is a `partition_point` slice |
| `level_buckets`, `event_id_buckets` | Candidate sets for those filters |
| `level_counts`, `top_sources`, `top_event_ids` | Summary strip and sidebar bars |
| `search_hay` | Lowercased message + ids + source/computer/channel + EventData values |
| `user_hay` / `ip_hay` | NUL-joined lowercased values of the username and IP fields |

`search_hay` is the P1.4 change: a free-text query used to rebuild and lowercase
that string for every event on every request. It is now built once (~230 bytes
per event, 43 MB for 195k events). `user_hay`/`ip_hay` are joined with NUL so a
needle can never match across two separate field values.

## Filtering

`native/src/query.rs` narrows the candidate set before touching any event:

1. A time range becomes a slice of `ts_values` → `time_asc`.
2. `event_id` and `level` filters look up their buckets.
3. The smallest candidate set wins; if there is none, the whole log is scanned.
4. Remaining predicates run on that candidate set: level set, event id set,
   substring filters on source/computer/channel, `user_hay`/`ip_hay`,
   `notable`, then free-text terms against `search_hay`.

Free text is split into terms; `-term` negates, `/re/` compiles a
case-insensitive regex (linear-time engine), anything else is a lowercase
substring. Regex literals are matched against the precomputed haystack, so the
cost is a scan of the haystack, not of the XML.

Sorting reuses the precomputed orders. When a time slice already provides
chronological order, the result is restored to record order with an unstable
sort.

## Timeline

Buckets are pre-aggregated with an adaptive size from 1 second to 90 days,
targeting ~120 buckets, stacked by severity. A brush turns the selection into
`from`/`to` epoch seconds, which the filter path consumes like any other range.

## MCP layer

`native/src/mcp.rs` wraps the same session store in an rmcp `ServerHandler`:

- Every tool returns `Json<Envelope<T>>`, which rmcp turns into
  `structuredContent` plus a text fallback, with an `outputSchema` advertised.
- Payload builders (`row_out`, `summary_of`, `event_detail_of`, `parse_health_of`)
  are shared by the tools and the session resources, so a resource never invents
  a second shape.
- Log-derived text passes through `native/src/sanitize.rs`; message-like blocks
  are wrapped as `{ "value": …, "untrusted": true }`.
- Enable/disable/rotate are handled in `main.rs` behind an Origin check; see
  [MCP.md](MCP.md) for the threat model.

## Project structure

```text
evtx_viewer/
├── native/
│   ├── Cargo.toml
│   ├── data/
│   │   ├── event_ids.json   # embedded event-ID catalog
│   │   └── findings.json    # embedded findings rules
│   ├── src/
│   │   ├── main.rs          # axum server, routes, session store, MCP gate
│   │   ├── lib.rs           # library target (everything below, for tests)
│   │   ├── catalog.rs       # catalog parsing + lookup
│   │   ├── findings.rs      # bundled rules + windowed evaluation
│   │   ├── investigate.rs   # neighbours, failed-logon bursts, user logons
│   │   ├── model.rs         # events, sessions, wire types (Untrusted, …)
│   │   ├── parse.rs         # EVTX -> normalized events + parse issues
│   │   ├── query.rs         # filters, search, sorting
│   │   ├── sanitize.rs      # strips control/ANSI/invisible characters
│   │   ├── timeline.rs      # volume histogram buckets
│   │   ├── logon.rs         # 4624/4634 pairing
│   │   ├── csvout.rs        # CSV export
│   │   └── config.rs        # persisted MCP settings and token
│   └── tests/               # integration tests, 3 small .evtx fixtures,
│                            # an ignored filter benchmark
├── docs/                    # MCP.md, QUERY.md, API.md, ARCHITECTURE.md
├── index.html               # UI markup
├── src/
│   ├── style.css            # UI styles, served at /style.css
│   └── app.js               # UI script, served at /app.js
├── install.sh               # test, then build the release binary
├── run.sh                   # build if needed, then start the server
└── LICENSE
```

## Performance

Measured end to end through the HTTP API on a 12-core machine:

| Log | Events | Parse | Filtered search | CSV export |
|---|---|---|---|---|
| 1.1 MB | 122 | ~0.02 s | ~0.002 s | ~0.001 s |
| 18.9 MB | 29,447 | ~0.9 s | ~0.03 s | ~0.04 s |
| 125.8 MB | 195,064 | ~5.8 s | ~0.14 s | ~0.23 s |

Parsing dominates; filtering and export are native index walks. The previous
Flask + `python-evtx` stack needed ~210 s for the 18.9 MB log.

The synthetic benchmark (`cargo test --release --test filter_bench -- --ignored
--nocapture`) builds 195k events and times each filter path:

| Path | Before precompute | After |
|---|---|---|
| Literal matching every row | ~63 ms | ~26 ms |
| `user=` filter | ~62 ms | ~8 ms |
| Case-insensitive regex over all rows | — | ~24 ms |
| No filter (200-row page walk) | — | ~0.07 ms |

Building and indexing those 195k synthetic events (`finalize`, no file parsing):
~0.94 s in release. The trade-off is memory:
43 MB of haystack for 195k events, roughly 230 bytes per event, on top of the
parsed fields. Raw XML is still not kept.

## Limitations

- **Local use only.** The UI and REST endpoints have no authentication and no
  CSRF protection; only `/mcp` is token-gated. `HOST` stays on loopback by
  default. Deciding whether to protect REST when `HOST` is changed is still
  open — see the note in `PLAN.md`.
- **In-memory sessions.** Parsed events are lost on restart. One file is loaded
  at a time: a new upload drops the previous session and deletes its file.
- **Upload files are cleaned up on the next upload.** Files live in
  `/tmp/evtx_uploads` with mode `0600`; the last one is removed when the process
  exits but not on shutdown.
- **No MCP progress notifications** — rmcp 3.12 does not pass the request context
  to tool handlers.
- **Dark theme only**, and the findings rules are not yet surfaced in the UI.

## Tests

```bash
cd native
cargo test --offline                                    # unit + integration
cargo clippy --offline --all-targets -- -D warnings
cargo test --release --test filter_bench -- --ignored --nocapture
```

The integration fixtures are three small `.evtx` files in `native/tests/fixtures`
(4624/4625 logon activity, a Kerberos password spray, RDP tunnelling). Tests run
offline; no network access is required.
