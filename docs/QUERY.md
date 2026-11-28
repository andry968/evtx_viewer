# Query syntax

The search box accepts structured filters and free text at the same time. The UI
parses what you type and turns it into ordinary `/events` parameters, so the same
query can be reproduced over the HTTP API (see [API.md](API.md)) or from an agent
(MCP tools take the filters as separate arguments).

## Filters

| Filter | Example | Matches |
|---|---|---|
| `level:` | `level:error` | Severity. Aliases: `crit`, `err`, `warn`, `info`, `verb` |
| `event_id:` / `eid:` | `event_id:4625` | Event ID; comma-separate for several |
| `source:` | `source:"Microsoft-Windows-Security-Auditing"` | Provider, substring |
| `computer:` | `computer:DC01` | Computer name, substring |
| `channel:` | `channel:Security` | Channel, substring |
| `user:` | `user:svc_backup` | `TargetUserName` / `SubjectUserName`, substring |
| `ip:` | `ip:10.20.4` | `IpAddress`, `SourceIp`, `DestinationIp`, `ClientAddress` |
| `notable:` | `notable:1` | `1` restricts to catalog-notable events, `0` removes that restriction |

Any token that is not a recognised `key:value` is free text. Quote a value that
contains spaces.

## Free text

Free text is matched against one haystack per event: message, event ID, source,
computer, channel, and every EventData value. It is case-insensitive.

| Syntax | Example | Meaning |
|---|---|---|
| plain words | `failed logon` | every word must appear somewhere |
| `"phrase"` | `"audit log cleared"` | still split into words, all must appear |
| `-term` | `logon -service` | must **not** contain `service` |
| `/pattern/` | `/462[45]/` | case-insensitive regex over the whole haystack |

Regexes run on Rust's linear-time engine, so a pattern always finishes in bounded
time. Lookaround and backreferences are unsupported; a pattern that fails to
compile is treated as a literal string. Patterns are capped at 200 characters.

## Logic

- **Different filters are ANDed.**
- **Multiple values for one filter are ORed.**

```text
level:crit,err ip:10.20.4
```

means: (Critical **or** Error) **and** IP contains `10.20.4`.

```text
level:error event_id:4625 user:svc_backup "failed logon"
```

means: Error **and** 4625 **and** user matches `svc_backup` **and** the haystack
contains both `failed` and `logon`.

Negation and regex terms are ANDed with everything else:

```text
level:error -service /0x0*5/
```

## Examples

```text
level:error
notable:1
event_id:4624,4625
source:"Service Control Manager"
computer:DC01 level:warning,error
user:administrator ip:10.0.0.
"audit log cleared"
/462[45]/ -localhost
```

Hunt-flavoured starting points:

```text
event_id:4625 user:svc_               # service account spray against one account
event_id:4688 channel:Security        # process creation
event_id:1102                          # log cleared
level:crit,err notable:1               # high-priority failures first
event_id:7045                          # service installed (System channel)
```

## Autocomplete and chips

- Typing `level:` suggests severities; `source:` and `event_id:` suggest values
  from the loaded file.
- `Arrow Up` / `Arrow Down` move through suggestions, `Enter` accepts, `Escape`
  dismisses.
- Every parsed condition appears as a chip under the toolbar; click `×` to drop
  just that condition.

## Interaction with the sidebar

- Typing `level:`, `event_id:` or `source:` updates the matching sidebar control.
- **Apply Filters** makes the sidebar authoritative: those tokens are removed from
  the search box so your checkbox/input changes are not overwritten.
- Toggling a **Level** checkbox re-runs the search immediately; the other sidebar
  controls wait for **Apply Filters**.

## Everything that filters

| Control | Effect |
|---|---|
| Level checkboxes | Applies immediately |
| Event ID field | Exact Event ID match |
| Source field | Partial provider match |
| Notable events only | Restricts to catalog-notable IDs |
| Search box | Query syntax + free text |
| Timeline brush | Restricts to a time window |
| Volume Graph menu | Shows or hides the histogram (remembered) |
| Top Sources / Top Event IDs bars | Filter by that provider or ID |
| Reset range | Clears the timeline range |

Sidebar filters, query filters, the time range and the notable toggle all
combine with **AND**. The timeline range survives paging and filter changes until
you reset it.
