# Gateway Trace Outbox Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Persist Gateway audit summaries and durable trace-expansion outbox jobs synchronously, then expand full trace events in the Worker.

**Architecture:** The Gateway transaction creates an audit session and one idempotent `gateway_trace_expand` worker job. The Worker handles that job under its existing lease/retry protocol and writes full events idempotently. Capacity reports expose outbox counts and require a successful drain before qualification is accepted.

**Tech Stack:** Python 3, unittest, PostgreSQL 16, existing `worker_jobs` store contract, Docker Compose.

---

### Task 1: Store Outbox Contract

**Files:**
- Modify: `traceguard/postgres_store.py`
- Modify: `traceguard/store.py`
- Modify: `traceguard/store_protocol.py`
- Test: `tests/test_postgres_store_unit.py`

- [ ] Write failing tests that assert `create_gateway_trace_outbox(session_id, events, summary)` inserts the session and one worker job in one transaction, rejects a duplicate idempotency key without a second job, and exposes `pending`, `completed`, `retry`, and `dead_letter` counts for `gateway_trace_expand`.
- [ ] Run `python3 -m unittest tests.test_postgres_store_unit -v`; expected failure is missing `create_gateway_trace_outbox`.
- [ ] Implement `create_gateway_trace_outbox` on both stores. The job payload is `{session_id, events, event_sha256}`; the idempotency key is `gateway-trace:<session_id>`; session metadata includes summary and digest. Add `gateway_trace_outbox_counts` to the protocol and both stores.
- [ ] Run the store unit tests; expected PASS.
- [ ] Commit only store and store-test files with message `feat: add durable gateway trace outbox`.

### Task 2: Idempotent Worker Expansion

**Files:**
- Modify: `traceguard/postgres_schema.py`
- Modify: `traceguard/postgres_store.py`
- Modify: `traceguard/service.py`
- Test: `tests/test_service_entrypoints.py`

- [ ] Write failing migration and Worker tests asserting `audit_events.outbox_event_id` is unique; a repeated `gateway_trace_expand` job inserts each event once; and the default worker starts with a PostgreSQL store-backed durable scheduler.
- [ ] Run `python3 -m unittest tests.test_postgres_store_unit tests.test_service_entrypoints -v`; expected failures identify absent event IDs, conflict-safe insert, and default handler.
- [ ] Add a migration for nullable `outbox_event_id` with a unique partial index. Create stable UUID event IDs before the outbox transaction. The worker uses `INSERT ... ON CONFLICT (outbox_event_id) DO NOTHING` for each event, then existing scheduler completion.
- [ ] Update `run_worker` construction so the CLI-created PostgreSQL store and `gateway_trace_expand` handler are passed to DurableWorkerScheduler.
- [ ] Run `python3 -m unittest tests.test_postgres_store_unit tests.test_service_entrypoints -v`; expected PASS.
- [ ] Commit migration, Worker, store, and focused tests with message `feat: expand gateway trace outbox idempotently`.

### Task 3: Gateway Handoff

**Files:**
- Modify: `traceguard/gateway_http.py`
- Test: `tests/test_gateway_http.py`

- [ ] Write a failing test asserting an allowed request calls `create_gateway_trace_outbox` once and never calls `create_session_with_events`.
- [ ] Run `python3 -m unittest tests.test_gateway_http -v`; expected failure identifies the old synchronous event path.
- [ ] Replace Gateway synchronous full-event persistence with `create_gateway_trace_outbox`, including decision/tool summary metadata.
- [ ] Run `python3 -m unittest tests.test_gateway_http -v`; expected PASS.
- [ ] Commit Gateway and tests with message `feat: enqueue gateway traces for durable expansion`.

### Task 4: Capacity Monitoring And Drain Gate

**Files:**
- Modify: `loadtest/run_capacity.py`
- Modify: `tests/test_capacity_tools.py`
- Modify: `docs/productization-handoff.md`

- [ ] Write failing tests for report resources containing real `gateway_trace_outbox` counts and for the report criterion `outbox_drained`.
- [ ] Run `python3 -m unittest tests.test_capacity_tools -v`; expected failure identifies absent outbox fields.
- [ ] Add a read-only PostgreSQL query helper to collect counts by job status. After measurement, poll for a bounded drain interval; record counts and set `outbox_drained` false if any qualifying job remains pending/running or dead-lettered.
- [ ] Run capacity tests and document the drain check; expected PASS.
- [ ] Commit monitoring changes with message `feat: report gateway trace outbox drain state`.

### Task 5: Capacity Requalification

**Files:**
- Create: `reports/gateway-capacity-outbox-smoke.json`
- Create: `reports/gateway-capacity-outbox-preflight.json`
- Create: `reports/gateway-capacity.json`

- [ ] Run `python3 -m unittest tests.test_postgres_store_unit tests.test_gateway_http tests.test_service_entrypoints tests.test_capacity_tools tests.test_compose_product -v`; expected PASS.
- [ ] Rebuild the three named Gateway services and Worker with protected Compose variables; verify all health checks pass.
- [ ] Run 20 RPS smoke, then a 200 RPS short preflight. Inspect P95, P99, error rate, achieved RPS, and outbox drain counts. Stop if any gate fails.
- [ ] Only after passing preflight, run 50 sessions, 200 RPS, 120-second warm-up, and 900-second measurement into `reports/gateway-capacity.json`.
- [ ] Commit inspected evidence and handoff facts with message `test: record outbox gateway capacity qualification`.
