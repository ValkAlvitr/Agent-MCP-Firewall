# Live Defense Console Design

## Goal

Show operators the decisions made for real MCP requests passing through TraceGuard, with a short update delay and a trace link for investigation. The existing S2 offline evaluation data is out of scope.

## Current Context

The console is rendered by `traceguard/server.py` and reads sessions and trace events from the SQLite audit store. MCP stdio and Streamable HTTP proxy commands can write traces to that store when started with `--audit-db`. The browser currently loads the session list during boot and has no periodic refresh or push connection. `trace_events.id` is an auto-incrementing database cursor. Runtime traces record `tool_call` and `decision` nodes with a shared `trace_id`.

## Design

Add a read-only Live Defense view to the existing console. The browser polls an authenticated incremental-events endpoint once per second. The endpoint accepts the last scanned event ID and a bounded page size, queries later records from the audit store, and returns the last scanned ID separately from any display events. This lets the cursor advance across non-MCP and internal trace rows without rescanning them. Polling uses the existing threaded HTTP server and same-origin authentication, and naturally resumes after a temporary disconnect.

Only sessions representing MCP proxy traffic are included. The endpoint returns an allowlisted projection of `tool_call` and `decision` records, with session metadata, grouped by the browser using session ID and `trace_id`. A decision can arrive after its tool call, so the browser updates an existing incomplete row when the decision arrives. A row shows timestamp, server, tool, decision (`allow`, `ask_user`, or `block`), risk, reason, and trace/session links. Summary counts are computed from the visible live window. The interface indicates connected, reconnecting, and error states and makes clear when no MCP proxy events are arriving.

The endpoint uses an explicit field allowlist. It never returns tool arguments, user request text, source contents, credentials, or raw event payloads. Existing audit redaction remains defense in depth; it is not the display policy. Existing authentication and role checks apply to this endpoint.

## Data Flow

1. An MCP proxy evaluates a call and writes its trace nodes to the configured audit database.
2. The browser requests events after its last scanned database event ID.
3. The server scans a bounded batch, advances the cursor to the last scanned database ID, filters to MCP sessions, and returns only approved fields from relevant nodes.
4. The browser appends or updates a trace row keyed by session and `trace_id`, then advances its cursor to the returned last-scanned ID.
5. On network failure, the browser retains the cursor and resumes polling when the request succeeds.

## Failure Behavior

An unavailable or unauthorized endpoint must not affect MCP request enforcement. The console shows stale/disconnected status and retries with bounded backoff. Malformed cursors are rejected. A large backlog is paged in bounded batches without skipping IDs. Missing decision nodes remain visible as an incomplete trace state rather than being presented as an allow.

## Validation

- API tests cover cursor paging, MCP-session filtering, event grouping, bounded results, auth/RBAC, and malformed cursors.
- Privacy tests assert arguments, user text, source content, raw payloads, and credential values do not appear in the response or rendered HTML.
- Browser-level or focused UI tests confirm live rows/counters update, trace links resolve, reconnect resumes from the last cursor, and an empty stream is clearly represented.
- Existing MCP enforcement behavior and existing console/session APIs remain unchanged.

## Explicit Non-Goals

- Connecting the completed 1290-case offline evaluation to the console as live traffic.
- Capturing MCP requests that bypass TraceGuard or are not configured to write to the audit database.
- Changing policy decisions, approvals, or enforcement behavior.
- Displaying request arguments, source text, or full trace payloads in the live list.
