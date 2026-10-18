# Sub-Agent Live Observability Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Distinguish model requests from tool-backend forwarding and let users open a persisted live Trace in Capability 4.

**Architecture:** Keep existing `backend_calls` response fields for compatibility, while adding explicit model-request and tool-backend counts to run results, persisted events, and snapshot statistics. Add a frontend action that fetches the selected run through the authenticated trace API and renders its actual nodes and edges alongside the existing offline acceptance Trace view.

**Tech Stack:** Python `unittest`, SQLite `LiveEventStore`, authenticated demo API, vanilla JavaScript, existing ECharts graph renderer.

---

### Task 1: Define Explicit Execution Counters

**Files:**
- Modify: `demo/run_litellm_filesystem_agent.py`
- Modify: `demo/auth_server.py`
- Test: `tests/test_litellm_filesystem_agent.py`
- Test: `tests/test_demo_auth.py`

- [ ] Test that a successful child dispatch reports one child model request, two total model requests (parent plus child), and zero tool-backend calls.
- [ ] Test that a blocked credential dispatch reports one total model request and zero child model requests or tool-backend calls.
- [ ] Implement additive `model_requests`, `child_agent_model_requests`, and `tool_backend_calls` fields while retaining `backend_calls` behavior for existing API consumers.
- [ ] Run the focused runner and API tests.

### Task 2: Persist And Aggregate The Counters

**Files:**
- Modify: `demo/live_event_store.py`
- Test: `tests/test_demo_auth.py`

- [ ] Test new snapshot totals for child model requests and tool-backend calls.
- [ ] Test opening an existing database schema and preserving historic backend counts.
- [ ] Add idempotent SQLite columns and a migration that classifies existing sub-agent records without resetting users' event data.
- [ ] Include explicit per-event counters and snapshot totals, then run event-store and auth API tests.

### Task 3: Display Unambiguous Counters

**Files:**
- Modify: `demo/traceguard-demo.js`
- Modify: `demo/traceguard-demo.css`

- [ ] Add a cumulative model-request counter and make the existing forwarding counter use only tool-backend calls.
- [ ] Show sub-agent model requests separately from tool-backend calls in scenario rows and run details.
- [ ] Check desktop and narrow layout via the existing local page and run `node --check`.

### Task 4: Open And Render A Live Trace In Capability 4

**Files:**
- Modify: `demo/traceguard-demo.js`
- Modify: `tests/test_demo_auth.py`

- [ ] Add a run-result action that fetches `/api/demo/traces/<trace_id>` with same-origin credentials and navigates to Capability 4.
- [ ] Render the fetched trace nodes, `agent_delegation` edge, decision, timestamps, and policy evidence while retaining the offline acceptance Trace as the default view.
- [ ] Include `subagent_run` nodes in graph labels and the timeline; show an explicit empty/error state for missing or unauthorized traces.
- [ ] Verify authenticated trace fetch, JavaScript syntax, and `git diff --check`.

### Task 5: Live Verification And Handoff

**Files:**
- Modify: `docs/frontend-live-integration-handoff-2026-10-16.md`

- [ ] Run the focused tests, compile modified Python, and check the live page and API.
- [ ] Verify a real benign sub-agent event counts model requests separately from tool forwards and opens its persisted live DAG.
- [ ] Verify the canary attack remains blocked before child dispatch and contributes zero tool-backend calls.
- [ ] Record results, migration behavior, and remaining scope in the handoff.
