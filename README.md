# EVTX Viewer

![Rust](https://img.shields.io/badge/Rust-1.7x-orange?style=flat-square&logo=rust)
![Axum](https://img.shields.io/badge/Axum-0.8-black?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Category](https://img.shields.io/badge/Category-Security-red?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Linux-lightgrey?style=flat-square&logo=linux)

**Read Windows Event Logs on Linux, in your browser.** No Windows, no Wine, no
Python, no Desktop App. Just Rust binary serves the API and a small static UI.

Open a `.evtx` file, see the shape of the log at a glance, narrow it down, read
the original XML, and **hand the same session to a local AI agent over MCP**.

<img width="1920" height="961" alt="Screenshot From 2026-11-28 22-16-48" src="https://github.com/user-attachments/assets/4dc48696-6729-49c8-8209-1c35f79a215a" />

---

## Why this exists

Analysing `.evtx` files on Linux usually means Wine, a Windows VM, or a pile of
CLI tools with different output shapes. This project does the common work
directly in the browser:

- **See the log** — severity mix, top providers, top event IDs, volume over time.
- **Narrow it** — one search box with structured filters, free text, negation, regex.
- **Read one record** — normalized fields, EventData, and the original XML.
- **Get help reading it** — an optional MCP server lets a local agent triage the
  session with 8 read-only tools, a findings-rule engine, and an event-ID catalog.

Built for blue-team triage, DFIR work, CTF/Sherlock practice, and threat hunting.

---

## Highlights

- **Triage at a glance** — summary strip, severity rails, and a `NOTABLE` badge
  driven by one embedded event-ID catalog (no second hardcoded list).
- **Timeline brush** — drag across the histogram to filter; the range survives
  paging and filter changes.
- **One search box** — `level:error event_id:4625 user:svc_backup "failed logon"`,
  plus `-term` negation and `/regex/`. See [docs/QUERY.md](docs/QUERY.md).
- **Pivots** — click any Event ID, source, channel, computer, user or IP in the
  detail panel to filter by it, or jump to a `±5m` / `±30m` window.
- **Logon sessions** — 4624/4634 paired by logon ID, with still-open sessions counted.
- **CSV export** of everything matching the current filters, not just the page.
- **MCP for Agents** — MCP server with bearer token, loopback-only,
  read-only tools, resources and prompts. See [docs/MCP.md](docs/MCP.md).
- **Native speed** — a 125 MB, 195k-event log parses in ~6 s and filters in
  ~0.14 s; queries are indexed walks, not full scans of raw XML.

---

## Requirements

- Linux
- Rust 1.75+ (<https://rustup.rs>)
- A modern browser

## Install

```bash
git clone https://github.com/andry968/evtx_viewer.git
cd evtx_viewer
chmod +x install.sh
./install.sh
```

`install.sh` runs the test suite, then builds `native/target/release/evtx_viewer`.

## Run

```bash
chmod +x run.sh
./run.sh                # port 5000
PORT=8080 ./run.sh      # another port
```

> Do not run with `sudo`. The app only reads the file you upload and binds a local port.

Open <http://localhost:5000> and drop a `.evtx` file onto the page. The server
prints a banner with the exact URL to copy, so you do not have to guess the port.

---

## How you use it

1. **Upload** — drag & drop; parsing runs in the background with chunk progress.
2. **Read the summary** — totals, severity split, and the volume histogram.
3. **Narrow** — brush the timeline, type a query, or use the sidebar filters.
4. **Inspect** — click a row for EventData, the original XML, and pivot buttons.
5. **Export** — CSV of the whole filtered result set.

---

## Performance

End to end through the HTTP API, on a 12-core machine:

| Log | Events | Parse | Filtered search | CSV export |
|---|---|---|---|---|
| 1.1 MB | 122 | ~0.02 s | ~0.002 s | ~0.001 s |
| 18.9 MB | 29,447 | ~0.9 s | ~0.03 s | ~0.04 s |
| 125.8 MB | 195,064 | ~5.8 s | ~0.14 s | ~0.23 s |

Parsing dominates. Free-text and `user=`/`ip=` filters read a precomputed
per-event haystack instead of rebuilding one per request: on a synthetic
195k-event bench a literal match over every row dropped from ~63 ms to ~26 ms,
and a `user=` filter from ~62 ms to ~8 ms. Reproduce it yourself:

```bash
cd native && cargo test --release --test filter_bench -- --ignored --nocapture
```

Details and the memory trade-off: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Agent access over MCP (Optional)

The viewer can expose the loaded sessions to a local agent — OpenCode, Claude
Code, Claude Desktop, OpenClaw, OpenAI Codex. It is **off by default**, bound to
loopback, and gated by a bearer token. One click on **MCP** in the toolbar turns
it on and shows ready-to-paste configs. The token survives restarts; after a
reload, use **Reveal** in the MCP panel to see it again. **Rotate & disconnect**
is only for a leaked token — it invalidates every connected agent.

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

An agent gets 8 read-only tools (current session, search, findings, neighbours,
logon pairs and per-user logons via `get_logons`, timeline and parse health via
`get_summary`, …),
session and catalog resources, and three guided prompts. Everything taken from
the log is sanitised and marked `untrusted: true`, so it cannot pose as
instructions.

Full reference, security model and client snippets: [docs/MCP.md](docs/MCP.md).

---

## Documentation

| Document | Contents |
|---|---|
| [docs/MCP.md](docs/MCP.md) | MCP server: setup, all tools/resources/prompts, findings rules, untrusted data, security model, client configs |
| [docs/QUERY.md](docs/QUERY.md) | Search syntax: filters, negation, regex, logic rules, examples, autocomplete |
| [docs/API.md](docs/API.md) | HTTP API: every endpoint, `/events` parameters, status and error shapes |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | How parsing, indexing and filtering work, project layout, benchmarks, limitations |

---

## Notable event IDs and catalog

Labels and the `NOTABLE` badge come from one embedded catalog
(`native/data/event_ids.json`). It holds **priority** event IDs with channel,
provider, category, key fields, ATT&CK references and a short analyst note — not
a complete list of Windows IDs. `triage_priority` is a hint about reading order,
not a severity verdict; `baseline_level` keeps the level Windows recorded.

Entries cite Microsoft's public audit-event and event-log documentation
(paraphrased) plus MITRE ATT&CK technique IDs. ATT&CK is © The MITRE Corporation
and is used with attribution under its terms of use.

---

## Limitations worth knowing

- **Local use only.** The UI and REST endpoints have no authentication; only
  `/mcp` is token-gated. Bind to `127.0.0.1` (the default).
- **In-memory sessions.** Parsed events live in RAM and disappear on restart.
- **One upload at a time.** A new upload drops the previous session and deletes
  old `.evtx` files in `/tmp/evtx_uploads` (directory `0700`, files `0600`).
  Files left after the last upload are still there after shutdown — remove the
  directory when you are done.
- **No MCP progress notifications** (rmcp 3.12 limitation); calls stay short instead.
- **Dark theme only**, and the UI does not yet expose the findings rules — they
  are available to agents today and to the UI next.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `cargo: command not found` | Install Rust (<https://rustup.rs>), re-run `./install.sh` |
| Linker errors while building | Install a C toolchain (`build-essential` on Debian/Ubuntu) |
| Port 5000 in use | `PORT=8080 ./run.sh` |
| Upload rejected | Only `.evtx` files are accepted |
| Timeline is empty | The log has no parseable timestamps |
| Agent cannot connect | Check **MCP** is on, the token is current, and the client points at `127.0.0.1` (not a container name) |

No log to test with? See
[sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
or [mdecrevoisier/EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack).

---

## License

MIT License — see [LICENSE](LICENSE). Contributions and suggestions are welcome.
