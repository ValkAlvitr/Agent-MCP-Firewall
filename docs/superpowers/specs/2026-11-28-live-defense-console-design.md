# Live MCP Defense in the Existing Console

## Goal

Show real MCP proxy decisions in the existing authenticated TraceGuard command center so operators can see allow, confirmation, and block activity as it happens. Keep offline S2 evaluation data out of the live feed.

## Current Context

The existing product UI is `demo/traceguard-demo.html` with its data/rendering in `demo/traceguard-demo.js` and authentication/API in `demo/auth_server.py`. The page already polls its per-user demo event store through `/api/demo/events`; actual MCP proxy audit records live in the project AuditStore database, normally `data/traceguard.db`. The separate `traceguard/server.py` Console is not the product UI requested here.

## Design

Add an authenticated `GET /api/demo/mcp-events?after=<id>&limit=<n>` route to the existing demo auth server. It reads only MCP session `tool_call` and `decision` events from the AuditStore and returns an explicit display-field allowlist plus a resumable database cursor. It must not return request arguments, user request text, source contents, credentials, or full event payloads.

Add a distinct “真实 MCP 实时防护” panel to the existing Safety Overview page. Poll the new same-origin endpoint every second, merge tool and decision records by session and trace ID, retain at most 500 rows, and show counts, timestamp, MCP server, tool, decision, risk, reason, and a short trace ID. Keep these rows and counts separate from the page's existing demo-generated event stream so users can distinguish real proxy activity from local demo runs.

## Data Flow

1. A configured MCP proxy writes its trace nodes to `data/traceguard.db`.
2. The authenticated overview requests MCP events after its last scanned database event ID.
3. The auth server scans a bounded page, filters to MCP proxy sessions, and projects only the approved fields.
4. The page merges records by session and trace ID; a later decision updates the row created by its tool-call record.
5. On an API failure, the page retains its cursor, shows reconnecting state, and resumes with bounded backoff.

## Validation

- API tests cover authentication, MCP-session filtering, cursor paging, invalid cursors, page bounds, and omission of arguments, user text, source contents, and raw payloads.
- Frontend checks confirm the panel and endpoint are part of the existing page, decisions are escaped, rows merge by trace, and existing navigation and demo event behavior remain intact.
- Existing AuditStore proxy persistence tests confirm that configured MCP proxies produce the event records consumed by this API.

## Explicit Non-Goals

- Connecting the completed 1290-case offline evaluation to the live dashboard.
- Displaying requests that bypass TraceGuard or are not configured to write to the same AuditStore database.
- Changing MCP policy, approval, or enforcement behavior.
- Mixing local demo events and real MCP proxy records into a single count.
