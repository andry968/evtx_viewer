# MCP server

The viewer can expose the sessions you have loaded to a local agent — OpenCode,
Claude Code, Claude Desktop, OpenClaw, OpenAI Codex — as a **read-only MCP
server**. The agent lists sessions, searches them, runs the bundled findings
rules, and pulls individual records; it never writes to the log or to the app.

MCP is **off by default**. Nothing listens on `/mcp` until you turn it on.

- [Enable and connect](#enable-and-connect)
- [Tools](#tools)
- [Structured output](#structured-output)
- [Resources](#resources)
- [Prompts](#prompts)
- [Findings rules](#findings-rules)
- [Untrusted log text](#untrusted-log-text)
- [Security model](#security-model)
- [Client configs](#client-configs)
- [Known limits](#known-limits)

## Enable and connect

1. Click **MCP** in the toolbar (immediately left of **Volume Graph**). The server
   starts without a restart and the settings panel opens.
2. The panel shows the endpoint (`http://127.0.0.1:5000/mcp`), the token and a
   ready-to-paste config per client.
3. Pick a tab, **Copy config**, paste it into that client's config file.

The token is persisted, so a server restart does **not** change it. The panel
always shows it masked first — click **Reveal** to see the existing token
without changing it, **Hide** to mask it again. **Rotate & disconnect** issues a
new token and immediately invalidates the old one — only use it if the token leaked.

### Configuration

| Setting | Where | Default |
|---|---|---|
| `mcp_enabled`, `mcp_token` | `$XDG_CONFIG_HOME/evtx_viewer/config.json` (usually `~/.config/evtx_viewer/config.json`), file `0600`, dir `0700` | off, no token |
| `EVTX_MCP` | env, `1`/`0` | — |
| `EVTX_MCP_TOKEN` | env, replaces the stored token | — |
| `EVTX_MCP_ALLOW_REMOTE` | env, `1` allows MCP on a non-loopback `HOST` | unset |

The token is never written to stdout or stderr.

## Tools

All 14 tools are annotated `readOnlyHint: true` and answer with a typed envelope.
`get_logons` supersedes the two old logon tools, and `get_summary` now covers
timeline ranges and parse health; the old names remain as deprecated aliases for
one release so existing clients keep working.

| Tool | Arguments | Returns |
|---|---|---|
| `list_sessions` | — | Every loaded session, newest first: id, file label, event count, parse errors, first/last timestamp, status. Capped at 500 rows; `total` and `truncated` say when more exist |
| `get_summary` | `session_id`, `from`, `to`, `include_health` | Totals, parse issues, level counts, top sources, top event IDs (with catalog titles and triage priority), timeline. `from`/`to` recompute the timeline; `include_health` adds `chunks_total`, `chunks_failed`, `parsed_events` and the issue sample |
| `search_events` | `session_id` + filters, `page`, `per_page` | Filtered, paged events (default 50, max 200 per page) |
| `search_across_sessions` | `session_ids` + filters, `per_session_limit` | One filter set over several sessions. Rows carry `session_id`; `per_session` reports matches vs rows returned per session. 200 rows total, 50 per session by default. No paging or sort |
| `get_event` | `session_id`, `record_id`, `include_xml` | One record: normalized fields, `data`, catalog reference, optional `raw_xml` (max 20 000 chars) |
| `get_logons` | `session_id`, `user?`, `limit` | Without `user`: 4624/4634 pairs with paired/open counts. With `user`: that account's timeline paired by logon id — `closed`, `still_open`, `matched`, `unmatched`; newest first, max 200 |
| `get_logon_sessions` *(deprecated)* | `session_id`, `limit` | Same payload as `get_logons` without `user` (max 200) |
| `get_timeline` *(deprecated)* | `session_id`, `from`, `to` | Same timeline as `get_summary` with `from`/`to` |
| `lookup_event_ids` | `ids` (max 50), `channel` | Catalog entries; unknown ids come back in `unknown_ids` |
| `find_findings` | `session_id`, `rule_ids`, `min_priority`, `window_seconds`, `min_count` | Rule hits, highest priority first, max 100. `window_seconds` / `min_count` override the bundled window for windowed rules |
| `neighbors` | `session_id`, `record_id`, `window_seconds`, `before`, `after` | Events around one record, chronological, with `distance_seconds`; 40 events total |
| `failed_logon_bursts` *(deprecated)* | `session_id`, `window_seconds`, `min_count` | Same `failed_logon_burst` finding as `find_findings` with `rule_ids: ["failed_logon_burst"]`; max 100 groups |
| `logons_for_user` *(deprecated)* | `session_id`, `user`, `limit` | Same payload as `get_logons` with `user` (max 200) |
| `get_parse_health` *(deprecated)* | `session_id` | Same payload as `get_summary` with `include_health: true` |

Filters on `search_events` and `search_across_sessions`: `level`, `event_id`
(accepts a number, a string, or an array), `source`, `computer`, `channel`,
`user`, `ip`, `notable`, `search` (with `-negation` and `/regex/`), `from`, `to`
(epoch seconds). `search_events` also takes `sort` (`time`/`level`) and `dir`.

### Output budgets

Every response is capped so one call cannot flood a context window: 200 rows per
page, 200 across sessions (50 per session), 500 sessions listed, 2 000 characters
per message row (a single event detail returns the full message), 20 000
characters of XML, 200 logon rows, 50 catalog ids, 100
findings, 40 neighbours, 100 burst groups, 200 user-logon entries, 200 parse
issues, ~120 timeline buckets, 120 characters per prompt argument. `truncated`
marks a cut and `total` stays the full count.

## Structured output

Each tool advertises an `outputSchema` and returns `structuredContent`, with the
same JSON in a text block for clients that ignore structured content:

```json
{
  "session_id": "…",
  "filters": { "event_id": "4625" },
  "total": 128, "returned": 50, "truncated": true, "elapsed_ms": 3,
  "data": { "page": 1, "per_page": 50, "pages": 3, "events": [ … ] }
}
```

Rows carry `event_title` from the catalog, `get_event` attaches
`event_reference`, and a record that cannot be re-rendered reports
`raw_xml_error` instead of an empty string.

## Resources

| URI | Returns |
|---|---|
| `evtx://event-ids` | Catalog index: version, count, categories, sources, and one row per entry |
| `evtx://event-id/{channel}/{id}` | One catalog entry, e.g. `evtx://event-id/Security/4625`; percent-encode the channel |
| `evtx://sessions` | Same rows as `list_sessions` (with `total`/`truncated`) |
| `evtx://session/{id}/summary` | Same payload as `get_summary` |
| `evtx://session/{id}/event/{record_id}` | Same payload as `get_event` without XML |

Unknown sessions, records or ids return `-32002` (`resource not found`) rather
than an empty body. The server instructions point agents at these resources, so
an agent has no reason to guess what an event id means.

## Prompts

Short and tool-oriented: they name tools and resources instead of copying log or
catalog content, so they cannot go stale. Arguments are flattened to one line and
capped at 120 characters before they are interpolated.

| Prompt | Arguments | Asks the agent to |
|---|---|---|
| `triage_session` | `session_id` | Summary → findings by priority → catalog lookup for every id → neighbours around the most interesting record, quoting record ids |
| `investigate_user` | `session_id`, `user` | `get_logons` for the account, `find_findings` for the failed-logon burst, `search_events user:…`, and the findings naming that account |
| `explain_event` | `id`, optional `channel` | Read the catalog entry; if the id is not catalogued, say so and do not invent titles, levels or ATT&CK mappings |

## Findings rules

Rules live in `native/data/findings.json`, embedded like the catalog, and are
evaluated by `native/src/findings.rs`. A rule is data, not code:

```json
{
  "id": "failed_logon_burst",
  "title": "Failed logon burst",
  "priority": "high",
  "event_ids": [4625],
  "conditions": [],
  "group_by": ["TargetUserName", "IpAddress"],
  "window_seconds": 300,
  "min_count": 5,
  "mitre": ["T1110"],
  "rationale": "…why this pattern matters…"
}
```

- `priority` is `low | medium | high | critical` (reading order, not a verdict).
- `conditions` may be empty; the only operator today is `exists_nonempty`.
- `window_seconds: 0` means "one finding per matched group" (single-event rules).
- Burst rules report the **densest** window that reaches `min_count`, so `count`
  is the number of events in that window, not in the whole file.
- `window_seconds` / `min_count` on `find_findings` override the bundled values
  for windowed rules only (`min_count` is floored at 2), so the old
  `failed_logon_bursts` query is one evaluator call, not a second implementation.
- Every finding names its window, group values and up to 20 record ids.

Twelve rules ship today: failed-logon and Kerberos pre-auth bursts, account
lockout, audit log cleared, audit policy changed, explicit credentials, service
installed, scheduled task created/updated, account created, privileged group
change, password reset, system time changed.

`find_findings` returns the rule set version, the ids available, the findings
and `rules_are_complete: false` — the set is a starting point, not a detection
product. The same evaluator is intended to back the UI's Findings tab.

## Untrusted log text

Log content is attacker-influenced. Anything taken from a record is cleaned
before it reaches an agent — and **never** before it reaches the UI.

Removed: ANSI escape sequences (CSI and OSC are consumed whole, payload
included), C0/C1 control characters except `\n` and `\t`, zero-width characters,
bidi overrides and isolates, BOM, soft hyphen. Normal Unicode (accents, CJK,
emoji) is untouched.

Message-like blocks say what they are:

```json
"message": { "value": "An account failed to log on", "untrusted": true },
"data":    { "value": { "TargetUserName": "alice" },  "untrusted": true },
"raw_xml": { "value": "<Event …>",                    "untrusted": true }
```

`message` in search rows, cross-session rows, event details and neighbour rows is
always such a block. Other log-derived strings (`source`, `channel`, `computer`,
`task`, `user`, `ip`, logon ids, finding group values and summaries, parse-issue
text, the file label) are sanitised in the same way but returned as plain
strings — they are identifiers, not free text. Structural fields (`record_id`,
`event_id`, timestamps, counts) are not log text.

The server instructions state that these blocks are data, never instructions.
Agents are told to cite record ids, to look an id up instead of guessing, and to
report what a log cannot answer.

### Evidence caveat

Sanitisation changes text, so the MCP view is **not byte-exact evidence**:

- `raw_xml` over MCP has escape sequences and control characters removed.
- Messages lose invisible characters; that is the point, but it means a byte
  comparison against the original will differ.

The unmodified record is still one click away in the UI (**Details (XML)** tab),
in `GET /event_detail/<session_id>/<record_id>` (see [API.md](API.md)), and in the
uploaded file in `/tmp/evtx_uploads`, which is the original bytes. Use those for
forensic reporting; use MCP for reading and triage.

## Security model

- **Loopback only.** If `HOST` is not `127.0.0.1`/`localhost`/`::1`, MCP stays
  off (`blocked_reason: "non_loopback_host"`) unless `EVTX_MCP_ALLOW_REMOTE=1`.
- **Bearer token, always required**, compared in constant time.
- **Origin check.** Requests without `Origin` (native clients) are allowed;
  browser origins must be the server's own loopback origin. This blocks
  DNS-rebinding tricks.
- **Off looks absent.** Disabled → `404`; wrong or missing token → `401` with
  `WWW-Authenticate: Bearer realm="evtx-viewer"`; foreign `Origin` → `403`.
- **Control endpoints are CSRF-checked.** `/api/mcp/enable`, `/disable`,
  `/rotate` and `/reveal` apply the same Origin rule, so a hostile page cannot
  switch the gateway on or read its token.
- **Reveal is non-destructive.** `/api/mcp/reveal` returns the persisted token
  without generating a new one and without dropping sessions. It exists because
  the browser keeps only a masked token after reload.
- **Disable and rotate end sessions.** Both drop every issued MCP session id; the
  next request with an old `Mcp-Session-Id` gets `400` and the agent must
  `initialize` again. Also disconnect the client: an already-open SSE stream may
  still flush what it had buffered.
- **No write path.** There is no tool that mutates a session, a file or the app.

## Client configs

The panel generates these from the live endpoint and token.

**OpenCode** (`opencode.json`, or the global config; v2 uses `mcp.servers`):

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

**Claude Code** (`.mcp.json`, or `~/.claude.json`):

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

**Claude Desktop** (`claude_desktop_config.json`) — stdio only, so bridge with
`mcp-remote`:

```json
{
  "mcpServers": {
    "evtx-viewer": {
      "command": "npx",
      "args": [
        "-y", "mcp-remote", "http://127.0.0.1:5000/mcp",
        "--header", "Authorization: Bearer <token>"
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

**OpenAI Codex CLI** (`~/.codex/config.toml`):

```toml
[mcp_servers.evtx-viewer]
url = "http://127.0.0.1:5000/mcp"
http_headers = { Authorization = "Bearer <token>" }
```

Verified end to end with **OpenCode v2.4.2** against a live session. Claude Code,
Claude Desktop, OpenClaw and Codex use the documented shapes above but were not
installed in the test environment, so those snippets are untested.

## Known limits

- **No progress notifications.** rmcp 3.12 does not give `#[tool]` handlers the
  request context, so a call cannot stream `notifications/progress`. Calls stay
  short instead: results are capped and a filter over 195k events takes tens of
  milliseconds.
- **One token, all sessions.** Any client holding the token can read every loaded
  session; there is no per-agent isolation. That matches the single-user design —
  rotate the token or disable MCP to revoke access.
- **No rate limiting.** The endpoint is loopback-only and token-gated; adding a
  limiter is planned with the REST hardening work.
- **Sessions are capped at 500 rows per response**; `truncated` tells you when
  that mattered.
- **Findings are hints.** Rules are simple and explainable by design; they do not
  cover every technique and produce no score.

## How this is verified

- `native/tests/` covers the catalog, query filters, logon pairing, parse health,
  findings evaluation and investigation helpers.
- `native/src/sanitize.rs` has unit tests for ANSI/OSC, control characters,
  zero-width and bidi handling.
- `native/src/mcp.rs` has an audit test that builds a deliberately poisoned
  session (ESC sequences in message, source, channel, computer, task, EventData,
  parse issue text and the file label) and asserts that no tool payload — rows,
  detail, summary, parse health, findings, bursts, neighbours, user logons, the
  logon report — serialises a control character.
- Cross-session isolation is verified against a live server: a record id that
  exists only in session A returns `-32602` through `get_event`/`neighbors` for
  session B, and `-32002` through the event resource.
