# Live Defense Console Implementation Plan

> **For agentic workers:** Execute this plan task by task in this session. Keep changes scoped to the listed files and use test-first steps.

**Goal:** Add a read-only, near-live console view of real MCP proxy decisions with safe event projection and resumable updates.

**Architecture:** Query `tool_call` and `decision` rows from the SQLite audit store using the global trace-event ID as a cursor, restricted to MCP proxy session kinds. Expose an authenticated bounded REST endpoint and poll it every second from a new view in the existing console; the browser merges rows by session and trace ID.

**Tech Stack:** Python 3, SQLite, `ThreadingHTTPServer`, embedded HTML/JavaScript, `unittest`.

---

## File Map

- Modify `traceguard/store.py` to query bounded MCP trace events after a database ID and return a safe cursor boundary.
- Modify `traceguard/server.py` to expose an authenticated, allowlisted event projection and add the live view and poller to the existing console.
- Modify `traceguard/auth.py` to grant the new read-only route to the same roles that can read session reports.
- Modify `tests/test_store.py` for cursor/filter behavior and `tests/test_server.py` for route auth and rendered console behavior.

## Task 1: Add Incremental MCP Event Query

**Files:** `traceguard/store.py`, `tests/test_store.py`

- [x] Add a test that creates one `mcp_stdio` session and one non-MCP session, inserts `tool_call`, `decision`, and `trace_edges` events, then verifies only MCP `tool_call` and `decision` rows are returned after the supplied ID.
- [x] Add a test that verifies the returned cursor advances to the last matching row when a page fills, advances to the database high-water ID when no matching events remain, and does not skip matching rows across a two-page read.
- [x] Implement `AuditStore.list_live_mcp_events(after_id: int, limit: int = 100) -> dict[str, Any]`. Validate nonnegative integer cursor and clamp the page size to 1..250. In one read transaction, capture the database high-water ID and query only session kinds `mcp_stdio` and `mcp_http` and event types `tool_call` and `decision` with `id > after_id AND id <= high_water`, ordered by ID, limited to `page_size + 1`. Return at most `page_size` rows plus `{last_scanned_id, has_more}`. If the extra row exists, set the cursor to the last returned event ID; otherwise advance it to `high_water` so non-display rows are not rescanned.
- [x] Run `python -m unittest tests.test_store -v` and confirm all store tests pass.
- [x] Commit the store and test changes as `feat: query incremental MCP audit events`.

## Task 2: Expose the Read-Only Live Events API

**Files:** `traceguard/server.py`, `traceguard/auth.py`, `tests/test_server.py`

- [x] Add API tests for `GET /api/live/events?after=0&limit=100`, verifying the response contains the cursor and allowlisted event fields, and omits arguments, user request text, source content, internal `_traceguard_*` fields, and raw payloads.
- [x] Add API tests for invalid/negative cursors, page limits, and unauthenticated access. Verify an authenticated developer can read the route and a role without report-read permission cannot.
- [x] Implement the GET route by calling `list_live_mcp_events`. Project event rows into only `id`, session ID/name, trace ID, event type, timestamp, tool/server for `tool_call`, and decision/risk/reason for `decision`. Never serialize `payload_json` or the source payload wholesale.
- [x] Add `/api/live/events` to the report-read role rules so the established read-only roles can access it without gaining any write permission.
- [x] Run `python -m unittest tests.test_server tests.test_auth -v` and confirm all route and role tests pass.
- [x] Commit the API and test changes as `feat: expose safe live defense events`.

## Task 3: Add the Live Defense View

**Files:** `traceguard/server.py`, `tests/test_server.py`

- [x] Add a console HTML test confirming the Live Defense view, event list, three decision states, and connection indicator are present, while request-argument labels and raw payload rendering are absent from the live view.
- [x] Add the view to the existing console navigation. Render a compact live event table with time, MCP server, tool, decision, risk, reason, and a link to the session trace. Include live-window counts for allow, ask_user, and block plus connected/reconnecting/error/empty states.
- [x] Implement a one-second non-overlapping poll loop using `fetch('/api/live/events?after=...')`. Keep the last scanned ID across failures; use bounded exponential backoff on errors; page through `has_more` immediately until caught up. Merge event records by `(session_id, trace_id)` so a later decision updates its earlier tool-call row. Cap retained rows at 500 and recompute visible-window counts after each update.
- [x] Ensure the poller stops while the page is hidden and resumes immediately when it becomes visible. Keep all dynamic text escaped with the existing `escapeHtml` helper.
- [x] Run `python -m unittest tests.test_server tests.test_store tests.test_auth -v`; all 52 tests passed. Also run `tests.test_mcp_proxy.MCPProxyTests.test_cli_runs_stdio_proxy_from_saved_mcp_server_config` and Node syntax validation; both passed.
- [ ] Full `python -m unittest discover -s tests -v` was interrupted after roughly nine minutes in unrelated archive tests; discovery also reported import errors for modules absent from this isolated worktree.
- [ ] Commit the UI and tests as `feat: add live MCP defense console view`.

## Acceptance Checklist

- A configured MCP proxy writes a call to its audit DB; the console shows its tool call and final decision within roughly one second.
- A later decision event updates the same trace row; it never creates a duplicate request row.
- Polling resumes from the last cursor after a temporary request failure and drains paged backlogs without skipping events.
- The API and page never expose tool arguments, user text, source content, credential fields, or full audit payloads.
- The Live Defense endpoint remains read-only and uses the existing console authentication and role boundaries.
- The offline S2 evaluation remains disconnected from this live view.
