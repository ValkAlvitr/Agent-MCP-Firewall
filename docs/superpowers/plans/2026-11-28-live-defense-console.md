# Live MCP Defense Console Implementation Plan

> **For agentic workers:** Execute this plan task by task in this session. Keep the existing product UI and authentication boundary; do not create another console.

**Goal:** Show real MCP proxy decisions in the existing authenticated TraceGuard Safety Overview.

**Architecture:** Use the AuditStore's global event cursor to query `tool_call` and `decision` records for MCP sessions. Expose them through the existing demo auth server and render them in a separate overview panel, distinct from the per-user demo event stream.

**Tech Stack:** Python 3, SQLite, existing `demo/auth_server.py`, embedded JavaScript in `demo/traceguard-demo.js`, CSS, `unittest`, Node.

---

## File Map

- `traceguard/store.py`: bounded incremental MCP trace query.
- `demo/auth_server.py`: authenticated `/api/demo/mcp-events` route and safe projection.
- `demo/traceguard-demo.js`: cursor poller, trace merge, counts, and Safety Overview panel.
- `demo/traceguard-demo.css`: responsive panel/table styling.
- `tests/test_store.py`, `tests/test_demo_auth.py`, `tests/test_demo_scripts.py`: query, auth/privacy, and existing-frontend checks.

## Task 1: Incremental Audit Query

**Files:** `traceguard/store.py`, `tests/test_store.py`

- [x] Test MCP session filtering, tool/decision row paging, high-water cursor behavior, and non-MCP exclusion.
- [x] Implement `AuditStore.list_live_mcp_events(after_id, limit)` with an atomic high-water mark, page size bounded to 1..250, and `has_more` cursor semantics.
- [x] Run `python -m unittest tests.test_store -v`.

## Task 2: Authenticated Product API

**Files:** `demo/auth_server.py`, `tests/test_demo_auth.py`

- [x] Add an authenticated API test covering unauthenticated denial, allowlisted MCP event projections, paging, malformed cursors, and omission of arguments, user text, offline traces, and raw payload fields.
- [x] Add `GET /api/demo/mcp-events?after=<id>&limit=<n>` to the existing auth server, reading the project AuditStore and returning only display-safe fields.
- [x] Run `python -m unittest tests.test_demo_auth.AuthServerTests.test_authenticated_mcp_live_events_are_projected_and_cursor_paged -v`.

## Task 3: Integrate the Existing Safety Overview

**Files:** `demo/traceguard-demo.js`, `demo/traceguard-demo.css`, `tests/test_demo_scripts.py`

- [x] Add a separate real-MCP panel to `overview()`, showing connection state, visible-window counts, and a bounded responsive event table.
- [x] Poll the new endpoint every second with non-overlapping requests, bounded error backoff, immediate backlog paging, retained cursor, and trace-keyed row updates. Escape every displayed field and retain no more than 500 rows.
- [x] Keep MCP events separate from `state.events`, demo counters, and the synthetic/demo timeline.
- [x] Add frontend contract assertions for the endpoint and panel; run the focused contract test and Node syntax validation.

## Task 4: Remove the Wrong Console Integration

**Files:** `traceguard/server.py`, `traceguard/auth.py`, `tests/test_server.py`, `tests/test_auth.py`

- [x] Remove the standalone Console endpoint, UI panel, role rule, and tests added before locating the existing product frontend. Keep the reusable AuditStore query.

## Verification

- [x] `python -m unittest tests.test_server tests.test_store tests.test_auth tests.test_demo_auth -q` completed with 75 passing tests.
- [x] `python -m unittest tests.test_demo_scripts.DemoScriptTests.test_frontend_uses_persisted_runtime_apis_instead_of_synthetic_event_stream -v` passed.
- [x] `node --check demo/traceguard-demo.js` and `python -m py_compile demo/auth_server.py traceguard/store.py` passed.
- [ ] Full repository discovery was not repeated; the prior run in this isolated worktree encountered unrelated module import errors and a long archive test.

## Acceptance Checklist

- Real MCP proxy calls from `mcp_stdio` or `mcp_http` sessions appear in the existing Safety Overview when proxy and UI use the same AuditStore database.
- A later decision updates the matching tool-call row; pagination and reconnect do not skip records.
- The API and page do not expose request arguments, user text, source content, or raw payloads.
- Existing demo events, offline evidence, navigation, and auth behavior remain separate and unchanged.
- The S2 offline evaluation remains disconnected from the live panel.
