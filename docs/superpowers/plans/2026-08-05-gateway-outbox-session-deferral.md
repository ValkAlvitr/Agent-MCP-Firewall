# Gateway Outbox Session Deferral Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remove the duplicate primary-store audit session write from Gateway trace outbox production while preserving durable, idempotent audit delivery.

**Architecture:** The primary store commits only the `gateway_trace_expand` job containing the session ID and complete event payload. The existing Worker batch writer remains the sole creator of audit sessions and events in the audit store, then completes the primary job after commit.

**Tech Stack:** Python 3, PostgreSQL, SQLite, unittest.

---

### Task 1: Remove Primary Session Insert From Outbox Production

**Files:**
- Modify: `tests/test_postgres_store_unit.py`
- Modify: `tests/test_worker_jobs.py`
- Modify: `traceguard/postgres_store.py`
- Modify: `traceguard/store.py`

- [ ] Write a failing PostgreSQL fake-connection assertion that `create_gateway_trace_outbox()` commits exactly one `worker_jobs` insert and no `audit_sessions` insert.
- [ ] Write a failing SQLite test that creates an outbox job and asserts `worker_jobs` contains the durable payload while `audit_sessions` has no row for its supplied session ID.
- [ ] Run `python -m unittest tests.test_postgres_store_unit tests.test_worker_jobs -v`; expect the old session-insert assertions to fail.
- [ ] Remove only the `audit_sessions` insert from each backend's `create_gateway_trace_outbox()` transaction. Retain event serialization, SHA-256 metadata inside the payload, idempotency key, attempts, due time, and the atomic `worker_jobs` insert.
- [ ] Run `python -m unittest tests.test_postgres_store_unit tests.test_worker_jobs -v`; expect PASS.
- [ ] Commit: `git commit -am "perf: defer gateway audit session creation"`.

### Task 2: Verify Worker-Owned Audit Creation

**Files:**
- Modify: `tests/test_service_entrypoints.py`
- Modify: `tests/test_postgres_store_unit.py`

- [ ] Write a failing scheduler/CLI test that sends a deferred job with a session ID and events to the registered batch handler, then asserts `write_outbox_traces_batch()` receives the session mirror row.
- [ ] Run `python -m unittest tests.test_service_entrypoints tests.test_postgres_store_unit -v`; expect the test to fail only if the mirror row is not retained.
- [ ] Keep `expand_gateway_traces()` row construction explicit: `session_id`, `kind="gateway_http"`, `name="gateway-backend"`, and `events` from the durable job payload. Do not return or log payload content.
- [ ] Run `python -m unittest tests.test_service_entrypoints tests.test_postgres_store_unit -v`; expect PASS.
- [ ] Commit: `git commit -am "test: verify worker creates deferred audit sessions"`.

### Task 3: PostgreSQL Integration And Qualification Gate

**Files:**
- Generate: `reports/gateway-capacity-worker-batch-smoke.json`
- Replace only after pass: `reports/gateway-capacity.json`

- [ ] Run `tests.test_postgres_store_integration` and `tests.test_store_backends` in the Compose private network with a temporary `TRACEGUARD_TEST_POSTGRES_DSN`; verify random schemas are removed after tests.
- [ ] Rebuild the Worker and Gateway images, redeploy 12 Workers and three Gateways, then verify the global backlog snapshot command is `instrumented`.
- [ ] Run the 50-session, 200-RPS, 30-second warm-up plus 120-second smoke with `--max-in-flight 200`; require P95 below 30 ms, P99 below 75 ms, error rate below 0.1%, target RPS sustained, and a non-growing backlog.
- [ ] Only if the smoke passes, run the 120-second warm-up plus 900-second formal workload into a candidate file. Verify all report criteria and replace `reports/gateway-capacity.json` atomically.
