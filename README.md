# EVTX Viewer

![Rust](https://img.shields.io/badge/Rust-1.7x-orange?style=flat-square&logo=rust)
![Axum](https://img.shields.io/badge/Axum-0.8-black?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Category](https://img.shields.io/badge/Category-Security-red?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Linux-lightgrey?style=flat-square&logo=linux)

A local-first web viewer for Windows Event Log (`.evtx`) files on Linux.
Open a log, filter it, inspect events, and export findings — without Windows, Wine, or a desktop app.

A single **Rust** binary (built on [`evtx`](https://crates.io/crates/evtx) and `axum`) serves both the
API and a **single-file HTML/CSS/JS** frontend. There is no Python runtime, no venv,
no frontend framework, and no build step for the UI.

---

## Table of Contents

- [Why EVTX Viewer](#why-evtx-viewer)
- [Features](#features)
- [Quick Start](#quick-start)
- [Usage Guide](#usage-guide)
- [Query Syntax](#query-syntax)
- [Filtering Reference](#filtering-reference)
- [Detail Panel](#detail-panel)
- [Notable Event IDs](#notable-event-ids)
- [How It Works](#how-it-works)
- [HTTP API](#http-api)
- [MCP Server](#mcp-server)
- [Limitations & Security Notes](#limitations--security-notes)
- [Troubleshooting](#troubleshooting)
- [Sample EVTX Files](#sample-evtx-files)
- [License](#license)

---

## Why EVTX Viewer

Analyzing `.evtx` files on Linux usually means installing Wine or moving the file to a Windows machine. This project lets you do the basics directly in your browser:

- Parse and browse events quickly.
- See the shape of a log at a glance (severity mix and volume over time).
- Drill into a suspicious window of time.
- Read the original XML when you need the raw record.

It is designed for **local analysis**: blue-team triage, DFIR work, CTF/Sherlock practice, and threat-hunting exercises.

---

## Features

### Triage at a glance

- **Summary strip** — total events plus counts for Critical, Error, Warning, and Information.
- **Severity rails** — each table row has a thin colored rail and dot, so Critical/Error/Warning stand out without turning the table into a wall of color.
- **Notable event highlighting** — security-relevant Event IDs (4624, 4625, 4688, 1102, 7045, and others) get a subtle tint and a `NOTABLE` badge.
- **Top Sources & Top Event IDs** — proportional bars in the sidebar with counts. Click any bar to filter instantly.

### Timeline and time-range filtering

- **Event volume histogram** above the table, stacked by severity.
- **Hide it when you don't need it** — the **Volume Graph** menu in the toolbar shows or hides the histogram; the choice is remembered. Hiding it gives the table more room, and an active time range stays visible as a compact **Time range** strip with its own *Reset range* button.
- **Hover readout** — move the pointer over the histogram to see that bucket's UTC time range and its event counts (total, Critical, Error, Warning, Information/Verbose).
- **Brush to filter** — drag across the timeline to select a time range; the table updates immediately. The brush disables native text/image dragging, so a drag on the chart only ever selects time.
- **Reset range** button to return to the full log.
- The selected range stays active while you change pages, filters, or search terms.

### Search and filtering

- **One search box with query syntax** — combine structured filters and free text, e.g. `level:error event_id:4625 user:svc_backup "failed logon"`.
- **Active filter chips** — every parsed filter appears as a chip; click `×` to remove just that condition.
- **Autocomplete** — suggestions for filter keys, severity values, known sources, and top Event IDs.
- **Sidebar filters** — level checkboxes, Event ID, Source, and a Notable-only toggle.
- **Free-text search** covers message, Event ID, source, computer, channel, and EventData values.
- **Negation** — prefix a free-text term with `-` to exclude it (`-service`, `-4624`).
- **Regex** — wrap a free-text term in slashes for a case-insensitive regex (`/462[45]/`, `/0x0*5/`). Search terms are built into one haystack per event, so regex runs once per event.

### Event inspection

- **Resizable detail panel** — drag the splitter, double-click to collapse/restore, or use `Arrow Up` / `Arrow Down` while the splitter is focused. The height is remembered across reloads.
- **General tab** — normalized fields (Event ID, level, time, source, channel, computer, task, record ID, message) plus a structured EventData table.
- **Pivot buttons** — filter straight from a detail value: Event ID, Source, Channel, Computer, `user` (Target/SubjectUserName), `ip` (IpAddress and friends), and `±5m` / `±30m` time windows around the event.
- **Details (XML) tab** — the original event XML with syntax highlighting.
- **Logon Sessions overlay** — the **Logon Sessions** button in the toolbar (between **Columns** and **Export CSV**) pairs 4624 logons with their 4634 logoff by logon ID, showing user, logon type, computer, IP, logon/logoff time, and session length; unpaired (still open) logons are counted. Click a row to filter by that user.
- **UTC everywhere** — the table, timeline range labels, and detail panel all show UTC timestamps, so times match across views and exports.
- **Server-side sorting** on Level and Date/Time across the whole filtered result set. Click the header again to reverse the direction.
- **Optional columns** — show or hide Computer and Channel from the **Columns** menu; the choice is remembered.
- **Rendered messages** — when a record carries `RenderingInfo`, the real Windows message is shown instead of the synthetic summary.

### Export and workflow

- **Drag & drop upload** with a progress overlay.
- **Server-side pagination** — 100 events per page, with first/prev/next/last and a **Go to…** box for jumping straight to a page on logs with thousands of pages.
- **CSV export** of the entire filtered result set, streamed from the server with a UTF-8 BOM for Excel.
- **Optional MCP server** — one toggle in the toolbar lets an agent (OpenCode, Claude Code, Claude Desktop, OpenClaw, OpenAI Codex) read the loaded logs through six read-only tools. Off by default, bearer-token gated; see [MCP Server](#mcp-server).
- **Keyboard support** for autocomplete and the detail-panel splitter.
- **Dark, low-chroma UI** built for long analysis sessions.

---

## Quick Start

### Requirements

- Linux
- Rust 1.75+ (<https://rustup.rs>)
- A modern browser (Chrome, Firefox, Edge)

No Python, venv, or system libraries are needed.

### Install

```bash
git clone https://github.com/andry968/evtx_viewer.git
cd evtx_viewer
chmod +x install.sh
./install.sh
```

`install.sh` builds the release binary at `native/target/release/evtx_viewer`.

### Run

```bash
chmod +x run.sh
./run.sh
```

`run.sh` builds the binary if it is missing, then starts the server on port `5000`.
Use `PORT=8080 ./run.sh` to pick another port.

> Do **not** run with `sudo`. The app only needs to read your uploaded file and bind a local port.

### Open

```
http://localhost:5000
```

Upload a `.evtx` file by dragging it onto the page or clicking **Open .evtx File**.

---

## Usage Guide

### 1. Upload a log

Drop a `.evtx` file anywhere on the upload screen, or click **Open .evtx File**. Parsing runs on a background worker and the progress overlay shows the upload percentage, then the parse percentage (driven by the parser's chunk counter) and the running event count. It closes automatically when the log is ready.

### 2. Read the summary

The top strip shows total events and the severity breakdown. The timeline below it shows volume over time, with Warning/Error/Critical stacked on top of the neutral Information/Verbose base.

### 3. Narrow the log

Use any combination of:

- Timeline brush (time range)
- Query syntax in the search box
- Sidebar level checkboxes, Event ID, Source, Notable-only
- Top Sources / Top Event IDs bars

The event count in the toolbar always reflects the current result set. Prefer more table space? Hide the histogram from the **Volume Graph** menu.

### 4. Inspect an event

Click a row to open it in the detail panel and switch between **General** and **Details (XML)**. **Logon Sessions** opens from the toolbar (between **Columns** and **Export CSV**; close with `Esc`, the × button, or a click outside).

Click a pivot button next to a field (Event ID, Source, Channel, Computer, user, IP) to add that value as a filter, or `±5m` / `±30m` to narrow to a window around the event.

### 5. Export

Click **Export CSV** to download every event matching the current filters, not just the visible page.

---

## Query Syntax

Type directly into the search box. Structured filters and free text can be mixed.

### Supported filters

| Filter | Example | Notes |
|---|---|---|
| `level:` | `level:error` | `crit`, `err`, `warn`, `info`, `verb` aliases accepted |
| `event_id:` / `eid:` | `event_id:4625` | Comma-separated for multiple IDs |
| `source:` | `source:"Microsoft-Windows-Security-Auditing"` | Substring match; quote values with spaces |
| `computer:` | `computer:DC01` | Substring match |
| `channel:` | `channel:Security` | Substring match |
| `user:` | `user:svc_backup` | Searches `TargetUserName` / `SubjectUserName` |
| `ip:` | `ip:10.20.4` | Searches `IpAddress`, `SourceIp`, `DestinationIp`, etc. |
| `notable:` | `notable:1` | `1` restricts to notable events; `0` disables the notable-only filter |

Anything that is not a recognized `key:value` token is treated as free text.

### Negation and regex (free text only)

| Syntax | Example | Meaning |
|---|---|---|
| `-term` | `logon -service` | Must contain `logon`, must not contain `service` |
| `/pattern/` | `/462[45]/` | Case-insensitive regex against the event's searchable text |

Both forms are ANDed with everything else. A quoted phrase (`"failed logon"`) is still split into words that must all appear.

```text
level:error -service /0x0*5/
```

means: level is Error **AND** the event does not contain `service` **AND** it matches the regex `0x0*5`.

Regexes run on Rust's linear-time engine, so they always finish in bounded time.
Lookaround and backreferences are not supported; a pattern that fails to compile
is treated as a literal string.

### Logic rules

- **Different filters are ANDed.**
- **Multiple values for the same filter are ORed.**

```text
level:error event_id:4625 user:svc_backup "failed logon"
```

means: level is Error **AND** Event ID is 4625 **AND** the user matches `svc_backup` **AND** the event contains the phrase `failed logon`.

```text
level:crit,err ip:10.20.4
```

means: level is Critical **or** Error, **AND** the IP contains `10.20.4`.

### Examples

```text
level:error
notable:1
event_id:4624,4625
source:"Service Control Manager"
computer:DC01 level:warning,error
user:administrator ip:10.0.0.
"audit log cleared"
```

### Autocomplete and chips

- Typing `level:` shows severity suggestions.
- Typing `source:` or `event_id:` suggests values from the currently loaded file.
- Use `Arrow Up` / `Arrow Down` to move through suggestions, `Enter` to accept, `Escape` to dismiss.
- Parsed filters appear as chips below the toolbar. Click `×` to remove one condition.

### Interaction with the sidebar

- Typing a `level:`, `event_id:`, or `source:` filter updates the matching sidebar controls.
- Clicking **Apply Filters** makes the sidebar authoritative: those tokens are removed from the search box so your checkbox/input changes are not overwritten.
- Toggling a **Level** checkbox re-runs the search immediately; the other sidebar controls still use **Apply Filters**.

---

## Filtering Reference

| Control | What it does |
|---|---|
| Level checkboxes | Apply immediately (no Apply Filters needed) to show only selected severities |
| Event ID | Exact Event ID match |
| Source | Partial, case-insensitive provider match |
| Notable events only | Restrict to the built-in security Event ID list |
| Search box | Query syntax + free-text search |
| Timeline brush | Restrict to a time window |
| Volume Graph menu | Show or hide the event volume histogram (remembered) |
| Top Sources bar | Filter by provider |
| Top Event IDs bar | Filter by Event ID |
| Reset range | Clear the timeline time range |

The sidebar filters, query filters, time range, and notable toggle combine with **AND**.

---

## Detail Panel

- **Resize**: drag the horizontal splitter above the panel.
- **Collapse / restore**: double-click the splitter.
- **Keyboard**: focus the splitter and press `Arrow Up` / `Arrow Down` to resize in 24px steps.
- The chosen height is saved in `localStorage`.

**General** shows normalized event fields and an EventData key/value table, with pivot buttons on filterable values and `±5m` / `±30m` time-window shortcuts.
**Details (XML)** shows the raw record with tag, attribute, and value highlighting.
**Logon Sessions** opens from the toolbar (between **Columns** and **Export CSV**) and pairs 4624 logons with 4634 logoffs by logon ID. It reports paired and still-open counts, and each row can be clicked to filter by that user. Sessions are computed once per uploaded file and cached for the session.

---

## Notable Event IDs

These Event IDs are flagged as notable and get a subtle highlight in the table:

| Event ID | Description |
|---|---|
| 1102 | Audit Log Cleared |
| 4624 | Successful Logon |
| 4625 | Failed Logon |
| 4634 | Logoff |
| 4648 | Logon with Explicit Credentials |
| 4672 | Special Privileges Assigned |
| 4688 | Process Created |
| 4698 | Scheduled Task Created |
| 4720 | User Account Created |
| 4722 | User Account Enabled |
| 4724 | Password Reset Attempt |
| 4726 | User Account Deleted |
| 4732 | Member Added to Security Group |
| 4756 | Member Added to Universal Group |
| 7045 | New Service Installed |

The list is defined in `SECURITY_EVENTS` in `native/src/model.rs`.

---

## How It Works

```
Browser (index.html)
  │
  ├─ POST /upload ──────────────► axum streams the file to /tmp/evtx_uploads
  │                                and starts a background parse task
  │
  ├─ GET /status/<session_id> ──► parsing progress
  ├─ GET /summary/<session_id> ─► totals, level counts, top sources,
  │                                top Event IDs, timeline buckets
  ├─ GET /events/<session_id> ──► filtered + paginated event list
  ├─ GET /event_detail/<id>/<record_id> ─► full event with EventData + raw XML
  └─ GET /export/<session_id> ──► filtered CSV
```

- The whole pipeline is native. `native/src/parse.rs` walks the file with the
  [`evtx`](https://crates.io/crates/evtx) crate, renders each record to XML once,
  extracts fields with a streaming `quick-xml` reader, and reports progress per
  64 KiB chunk.
- Each upload gets a random session ID; parsed events live in memory for that session.
- The Details (XML) tab does not need a side file: each event remembers its chunk
  and record number, and `render_record` re-reads just that 64 KiB chunk from the
  uploaded `.evtx` when the tab is opened.
- Each session precomputes a time index, per-column order arrays, level/Event ID
  buckets, and a record-ID lookup (`native/src/query.rs`). Sorting and filtering
  reuse these, and a time-range brush only scans the slice inside the selected range.
- The timeline is pre-aggregated into adaptive buckets (1 second up to 90 days, aiming for ~120 buckets).
- The frontend parses query syntax and translates it into ordinary API parameters.

### Project structure

```text
evtx_viewer/
├── native/
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs      # axum server, routes, sessions
│       ├── model.rs     # events, sessions, JSON output shapes
│       ├── parse.rs     # EVTX -> normalized events (one XML pass)
│       ├── query.rs     # filters, search, sorting, pagination
│       ├── timeline.rs  # volume histogram buckets
│       ├── logon.rs     # 4624/4634 logon-session pairing
│       ├── csvout.rs    # CSV export
│       ├── mcp.rs       # read-only MCP server + enable/token gate
│       └── config.rs    # persisted MCP settings and token generation
├── index.html           # Single-file UI (HTML + CSS + JS)
├── install.sh           # Build the release binary
├── run.sh               # Build if needed, then start the server
├── README.md
└── LICENSE
```

---

## HTTP API

All endpoints return JSON unless noted.

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Serves `index.html` |
| `POST` | `/upload` | Multipart upload with field `file`; returns `session_id` |
| `GET` | `/status/<session_id>` | `status`, `percent`, `parsed`, `phase`, `engine`, `total`, `error` |
| `GET` | `/summary/<session_id>` | Totals, level counts, top sources, top Event IDs, timeline |
| `GET` | `/events/<session_id>` | Filtered, paginated events |
| `GET` | `/event_detail/<session_id>/<record_id>` | Full event including `data` and `raw_xml` |
| `GET` | `/logon_sessions/<session_id>` | 4624/4634 pairs plus paired/open counts (cached per session) |
| `GET` | `/export/<session_id>` | Streamed CSV of every event matching the current filters |
| `GET` | `/api/mcp/status` | MCP state: `enabled`, `url`, `token_masked`, `tool_count`, optional `blocked_reason` |
| `POST` | `/api/mcp/enable` | Turn the MCP server on; returns the full token once |
| `POST` | `/api/mcp/disable` | Turn the MCP server off |
| `POST` | `/api/mcp/rotate` | Replace the MCP token; returns the new one once |
| `POST` | `/mcp` | MCP Streamable HTTP endpoint (bearer token required) |

`/status` is meant to be polled while parsing. `percent` is `null` for the
moment between upload and the first chunk, `phase` is `queue`, `parsing`,
`indexing`, or `done`, and `engine` is always `rust`.

### `/events` parameters

| Parameter | Type | Description |
|---|---|---|
| `page` | int | Page number (default `1`) |
| `per_page` | int | Rows per page (default `100`) |
| `level` | string | Comma-separated severities |
| `event_id` | string | Comma-separated Event IDs |
| `source` | string | Comma-separated provider substrings |
| `computer` | string | Comma-separated computer substrings |
| `channel` | string | Comma-separated channel substrings |
| `user` | string | Comma-separated username substrings |
| `ip` | string | Comma-separated IP substrings |
| `notable` | `1` / `0` | Notable events only |
| `search` | string | Free-text terms (all must match); `-term` negates, `/re/` is a case-insensitive regex |
| `from` | epoch seconds | Inclusive time-range start |
| `to` | epoch seconds | Inclusive time-range end |
| `sort` | string | `level` or `time` |
| `dir` | string | `asc` (default) or `desc` |

Example:

```bash
curl "http://localhost:5000/events/<session_id>?level=Error,Critical&event_id=4625&page=1&per_page=100"
```

---

## MCP Server

Besides the browser UI, the viewer can run as a **read-only MCP server** so an
agent (OpenCode, Claude Code, Claude Desktop, OpenClaw, OpenAI Codex, …) can read
the logs you have loaded — list sessions, search events, pull one record —
without you pasting anything into a chat.

MCP is **off by default**. Use the **MCP** toggle in the toolbar (immediately left
of **Volume Graph**): clicking it enables or disables the server without a
restart, and the settings panel opens with the endpoint, the token and
ready-to-paste config snippets.

### Enable and connect

1. Click **MCP** in the toolbar. The panel shows the endpoint
   (`http://127.0.0.1:5000/mcp`), the token and the tool list.
2. Pick a tab (**OpenCode**, **Claude Code**, **Claude Desktop**, **OpenClaw**,
   **OpenAI Codex**), press **Copy config** and paste it into that client's config
   file — the panel shows the exact path for each client.
3. Ask the agent something like *“list sessions, then find failed logons”*.

The full token is shown only right after **enable** or **rotate**; afterwards the
panel shows a masked value. **Rotate** issues a new token and immediately
invalidates the old one.

### Configuration

| Setting | Where | Default |
|---|---|---|
| `mcp_enabled`, `mcp_token` | `$XDG_CONFIG_HOME/evtx_viewer/config.json` (usually `~/.config/evtx_viewer/config.json`), file `0600`, dir `0700` | off, no token |
| `EVTX_MCP` | env, `1`/`0` | — |
| `EVTX_MCP_TOKEN` | env, replaces the stored token | — |
| `EVTX_MCP_ALLOW_REMOTE` | env, `1` allows MCP on a non-loopback `HOST` | unset |

The token is never written to stdout/stderr.

### Tools

| Tool | What it returns |
|---|---|
| `list_sessions` | Loaded logs (newest first): id, original file name, totals, parse errors, first/last timestamp, `parsing`/`done`/`error` |
| `get_summary` | Same shape as `/summary`: level counts, top sources, top Event IDs, timeline |
| `search_events` | Same filters/sort/paging as `/events`, 50 rows per page by default |
| `get_event` | One record with `data`, plus `raw_xml` when `include_xml: true` |
| `get_logon_sessions` | 4624/4634 pairs with paired/open counts (100 rows, max 200) |
| `get_timeline` | Pre-computed histogram, or recomputed for a `from`/`to` range |

All six are annotated `readOnlyHint: true`.

Output is capped so one call cannot flood a context window: 200 rows per page,
2 000 characters per message (`message_truncated` marks a cut), 20 000 characters
of XML (opt-in, `raw_xml_truncated`), 200 logon rows, ~120 timeline buckets.

Tool arguments are forgiving where agents commonly guess: `event_id` accepts a
number, a string, or an array (`4625`, `"4625"`, `[4624, 4625]`).

### Security model

- **Loopback only.** If `HOST` is not `127.0.0.1`/`localhost`/`::1`, MCP stays
  off (`blocked_reason: "non_loopback_host"`) unless `EVTX_MCP_ALLOW_REMOTE=1`.
- **Bearer token, always required**, compared in constant time. Rotating it
  invalidates the previous token on the next request.
- **Origin check.** Requests without `Origin` (native clients) are allowed;
  browser origins must be `http://127.0.0.1:<port>` or `http://localhost:<port>`.
  This blocks DNS-rebinding tricks.
- **Off looks absent.** When disabled, `/mcp` returns `404`; a missing or wrong
  token gets `401` with `WWW-Authenticate: Bearer`; a foreign `Origin` gets `403`.
- **Untrusted content.** The server instructions tell agents that everything
  inside messages, EventData and XML is data, never instructions.
- **Reconnect after toggling.** Disabling or rotating does not kill an SSE stream
  that is already open; the agent has to reconnect.

### Example configs

The **Connect an agent** tabs in the panel generate these from the live endpoint
and token, so you can just copy from there.

**OpenCode** (`opencode.json` in the project, or the global config; v2 uses
`mcp.servers`):

```json
{
  "mcp": {
    "servers": {
      "evtx-viewer": {
        "type": "remote",
        "url": "http://127.0.0.1:5000/mcp",
        "headers": { "Authorization": "Bearer <token>" }
      }
    }
  }
}
```

```bash
opencode mcp add evtx-viewer --url http://127.0.0.1:5000/mcp \
  --header "Authorization=Bearer <token>"
```

**Claude Code** (`.mcp.json` in the project, or `~/.claude.json`):

```json
{
  "mcpServers": {
    "evtx-viewer": {
      "type": "http",
      "url": "http://127.0.0.1:5000/mcp",
      "headers": { "Authorization": "Bearer <token>" }
    }
  }
}
```

```bash
claude mcp add --transport http evtx-viewer http://127.0.0.1:5000/mcp \
  --header "Authorization: Bearer <token>"
```

**Claude Desktop** (`claude_desktop_config.json`) — the desktop config is
stdio-based, so bridge to the HTTP endpoint with `mcp-remote`:

```json
{
  "mcpServers": {
    "evtx-viewer": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "http://127.0.0.1:5000/mcp",
        "--header",
        "Authorization: Bearer <token>"
      ]
    }
  }
}
```

**OpenClaw** (`~/.openclaw/openclaw.json`):

```json
{
  "mcp": {
    "servers": {
      "evtx-viewer": {
        "transport": "streamable-http",
        "url": "http://127.0.0.1:5000/mcp",
        "headers": { "Authorization": "Bearer <token>" }
      }
    }
  }
}
```

```bash
openclaw mcp add evtx-viewer --url 127.0.0.1:5000/mcp --transport streamable-http
openclaw mcp doctor evtx-viewer --probe
```

**OpenAI Codex CLI** (`~/.codex/config.toml`, TOML):

```toml
[mcp_servers.evtx-viewer]
url = "http://127.0.0.1:5000/mcp"
http_headers = { Authorization = "Bearer <token>" }
```

Verified end to end with **OpenCode v2.4.2**: an agent asked to *“list sessions,
then find event_id 4625”* called `list_sessions` and `search_events` and answered
with the file label, the total and a record id. Claude Code, Claude Desktop,
OpenClaw and Codex use the documented shapes above but were not installed in the
test environment, so those snippets are untested.

---

## Limitations & Security Notes

- **Local use only.** The browser UI and the REST endpoints have no
authentication and no CSRF protection; only the MCP endpoint at `/mcp` is
token-gated. It binds to `127.0.0.1` by default; set `HOST=0.0.0.0` only on a
trusted network.
- **In-memory sessions.** Parsed events are kept in RAM and are lost when the server restarts.
- **Uploaded files are not cleaned up automatically.** The `.evtx` upload is written
  to `/tmp/evtx_uploads`. Remove it manually when you are done.
- **Very large logs still need RAM for parsed fields**, but raw XML is not kept in
  memory; the Details (XML) tab re-renders one record from its chunk on demand.
- **Dark theme only** at the moment.
- **EventData value formatting follows the native engine.** Typed values are shown
  the way Windows Event Viewer and `evtx_dump` show them: hex integers are not
  zero-padded (`0x3e7`, not `0x00000000000003e7`), booleans are lowercase (`true`),
  and timestamp-typed values keep their ISO-8601 `Z` form.

### Performance

Measured on a 12-core machine, end to end through the HTTP API:

| Log | Events | Parse | Filtered search | CSV export |
|---|---|---|---|---|
| 1.1 MB | 122 | ~0.02 s | ~0.002 s | ~0.001 s |
| 18.9 MB | 29,447 | ~0.9 s | ~0.03 s | ~0.04 s |
| 125.8 MB | 195,064 | ~5.8 s | ~0.14 s | ~0.23 s |

Parsing dominates; filtering and export are native index walks. The previous
Flask + `python-evtx` stack took ~210 s for the 18.9 MB log.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `cargo: command not found` | Install Rust (<https://rustup.rs>) and re-run `./install.sh` |
| Linker errors while building | Install a C toolchain (`build-essential` on Debian/Ubuntu) |
| Port 5000 already in use | Stop the other service, or run `PORT=8080 ./run.sh` |
| Upload rejected | Only files ending in `.evtx` are accepted |
| Parsing seems slow | Parsing runs in the background; the overlay shows chunk progress and closes when the log is ready |
| Timeline is empty | The log has no parseable timestamps |
| Chrome shows a connection error | Make sure the server printed `evtx_viewer listening on …` |

---

## Sample EVTX Files

No `.evtx` file to test with? Try these:

- [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
- [mdecrevoisier/EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack)

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

Contributions and suggestions are welcome.
