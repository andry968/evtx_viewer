# HTTP API

All endpoints return JSON unless noted. The server binds to `127.0.0.1:5000` by
default (`PORT` and `HOST` override that).

> The UI and these REST endpoints have **no authentication**. Keep `HOST` on
> loopback. Only `/mcp` is token-gated — see [MCP.md](MCP.md).

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Serves `index.html` |
| `GET` | `/style.css` | UI stylesheet from `src/style.css` |
| `GET` | `/app.js` | UI script from `src/app.js` |
| `POST` | `/upload` | Multipart upload, field `file`; returns `session_id` |
| `GET` | `/status/<session_id>` | Progress, phase, counts, parse issues |
| `GET` | `/summary/<session_id>` | Totals, level counts, top sources, top event IDs, timeline |
| `GET` | `/events/<session_id>` | Filtered, paginated events |
| `GET` | `/event_detail/<session_id>/<record_id>` | Full event with `data` and `raw_xml` |
| `GET` | `/logon_sessions/<session_id>` | 4624/4634 pairs plus paired/open counts |
| `GET` | `/export/<session_id>` | Streamed CSV of the filtered result set |
| `GET` | `/api/mcp/status` | MCP state: `enabled`, `url`, `token_masked`, `tool_count`, `prompt_count`, catalog/findings versions, optional `blocked_reason` |
| `POST` | `/api/mcp/enable` | Turns MCP on; returns the full token once |
| `POST` | `/api/mcp/disable` | Turns MCP off and drops MCP sessions |
| `POST` | `/api/mcp/rotate` | Rotates the token; returns the new one once |
| `POST` | `/mcp` | MCP Streamable HTTP endpoint (bearer token required) |

## Upload

```bash
curl -F "file=@Security.evtx" http://127.0.0.1:5000/upload
# {"session_id":"…"}
```

Only names ending in `.evtx` are accepted. The file is written to
`/tmp/evtx_uploads` with `create_new` and mode `0600`; the parse runs in the
background.

## Status

```json
{
  "status": "parsing",
  "percent": 42,
  "parsed": 81123,
  "phase": "parsing",
  "engine": "rust",
  "parse_error_count": 2,
  "parse_issues": [
    { "chunk": 7, "record_id": 91234, "kind": "record_xml", "message": "…" }
  ]
}
```

- `phase` is `queue`, `parsing`, `indexing` or `done`.
- `percent` is `null` between upload and the first chunk.
- `parse_issues` keeps up to 200 `{chunk, record_id, kind, message}` samples;
  `kind` is `chunk_read`, `chunk_parse`, `record`, `record_xml` or `extract`.
  `parse_error_count` counts every problem, including the ones not sampled.

## `/events` parameters

| Parameter | Type | Description |
|---|---|---|
| `page` | int | Page number (default `1`) |
| `per_page` | int | Rows per page (default `100`) |
| `level` | string | Comma-separated severities |
| `event_id` | string | Comma-separated event IDs |
| `source` | string | Comma-separated provider substrings |
| `computer` | string | Comma-separated computer substrings |
| `channel` | string | Comma-separated channel substrings |
| `user` | string | Comma-separated username substrings |
| `ip` | string | Comma-separated IP substrings |
| `notable` | `1` / `0` | Notable events only |
| `search` | string | Free text; `-term` negates, `/re/` is a case-insensitive regex |
| `from` | epoch seconds | Inclusive time range start |
| `to` | epoch seconds | Inclusive time range end |
| `sort` | string | `level` or `time` |
| `dir` | string | `asc` (default) or `desc` |

Query semantics (AND/OR, negation, regex) are documented in [QUERY.md](QUERY.md).

```bash
curl "http://127.0.0.1:5000/events/<session_id>?level=Error,Critical&event_id=4625&page=1&per_page=100"
```

## Event detail

`/event_detail/<session_id>/<record_id>` returns the normalized fields plus
`data` (EventData key/value pairs) and `raw_xml`, re-rendered from the record's
own chunk. When the record cannot be rendered, the response carries
`raw_xml_error` instead of an empty string.

This endpoint returns the log **as recorded** — no sanitisation. The MCP tools are
the sanitised view; see [MCP.md](MCP.md#untrusted-log-text).

## Logon sessions

`/logon_sessions/<session_id>` pairs 4624 logons with their 4634 logoff by logon
ID and reports `paired`, `open` and `truncated`. Each row has user, logon ID,
logon type, computer, IP, start/end times and duration. Computed once per session
and cached.

## Export

`/export/<session_id>` streams CSV of **every** event matching the current
filters (not just the visible page), with a UTF-8 BOM for Excel.

## MCP control endpoints

`enable`, `disable` and `rotate` accept `POST` without a body and apply the same
Origin rule as `/mcp`: a foreign browser `Origin` gets `403`, so a hostile page
cannot switch the agent gateway on. `/api/mcp/status` is safe to poll.
