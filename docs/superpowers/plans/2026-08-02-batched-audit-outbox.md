# Batched Audit Outbox Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Sustain audit trace expansion for the Phase 6 200 RPS workload without weakening durable audit or retry guarantees.

**Architecture:** The audit Store creates the mirrored session and writes all events from one outbox payload in one PostgreSQL transaction. The Worker invokes this atomic audit operation and marks the primary job complete only when it returns. The event ID partial unique index remains the retry/idempotency boundary.

**Tech Stack:** Python 3, psycopg PostgreSQL driver, PostgreSQL 16, unittest, Docker Compose.

---

### Task 1: Store Batch Contract

**Files:**
- Modify: `tests/test_postgres_store_unit.py`
- Modify: `traceguard/postgres_store.py`

- [ ] **Step 1: Write the failing test**

```python
def test_write_outbox_trace_commits_mirror_and_all_events_once(self):
    connection = FakeConnection()
    store = PostgresAuditStore("dsn", connect=lambda *args, **kwargs: connection)
    store.write_outbox_trace(
        "session-1", kind="gateway_http", name="gateway-backend",
        events=[
            {"id": "event-1", "trace_id": "trace", "event_type": "decision", "timestamp": 1.0, "payload": {}},
            {"id": "event-2", "trace_id": "trace", "event_type": "result", "timestamp": 2.0, "payload": {}},
        ],
    )
    self.assertEqual(connection.commit_count, 1)
    self.assertEqual(len(connection.cursor_obj.executed), 3)
    self.assertIn("ON CONFLICT (id) DO NOTHING", connection.cursor_obj.executed[0][0])
    self.assertTrue(all("ON CONFLICT (outbox_event_id)" in sql for sql, _ in connection.cursor_obj.executed[1:]))
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests.test_postgres_store_unit.PostgresStoreUnitTests.test_write_outbox_trace_commits_mirror_and_all_events_once -v`

Expected: FAIL because `write_outbox_trace` does not exist.

- [ ] **Step 3: Write minimal implementation**

```python
def write_outbox_trace(self, session_id, *, kind, name, events):
    with self.transaction() as cursor:
        cursor.execute("INSERT INTO audit_sessions ... ON CONFLICT (id) DO NOTHING", (...,))
        for event in events:
            cursor.execute("INSERT INTO audit_events ... ON CONFLICT (outbox_event_id) WHERE outbox_event_id IS NOT NULL DO NOTHING", (...,))
```

- [ ] **Step 4: Run the Store unit tests**

Run: `python3 -m unittest tests.test_postgres_store_unit -v`

Expected: PASS.

### Task 2: Worker Uses The Atomic Audit Operation

**Files:**
- Modify: `tests/test_service_entrypoints.py`
- Modify: `traceguard/cli.py`

- [ ] **Step 1: Write the failing Worker contract test**

```python
audit_store.write_outbox_trace.assert_called_once_with(
    "session-1", kind="gateway_http", name="gateway-backend", events=payload["events"],
)
primary_store.complete_worker_job.assert_called_once()
```

- [ ] **Step 2: Run the focused test to verify it fails**

Run: `python3 -m unittest tests.test_service_entrypoints -v`

Expected: FAIL because the handler individually mirrors the session and events.

- [ ] **Step 3: Replace the per-event Worker writes**

```python
audit_store.write_outbox_trace(
    payload["session_id"], kind="gateway_http", name="gateway-backend", events=payload["events"],
)
```

- [ ] **Step 4: Run focused service and Store verification**

Run: `python3 -m unittest tests.test_service_entrypoints tests.test_postgres_store_unit -v`

Expected: PASS.

### Task 3: Rebuild And Requalify The Deployment

**Files:**
- Modify: `reports/gateway-capacity-outbox-preflight.json` (generated)
- Modify: `reports/gateway-capacity.json` (generated after gate)

- [ ] **Step 1: Rebuild and recreate only the Worker image/service**

Run: `docker compose -p traceguard-phase6 -f docker-compose.yml up -d --build --force-recreate traceguard-worker`

Expected: Worker running with `--interval 0.1`.

- [ ] **Step 2: Run the 200 RPS preflight and query primary outbox states**

Run: `python3 loadtest/run_capacity.py --base-url https://127.0.0.1:9443 --insecure --sessions 50 --rps 200 --warmup-seconds 30 --duration-seconds 120 --out reports/gateway-capacity-outbox-preflight.json`

Expected: P95, P99, and error-rate criteria pass; after drain there are zero `pending`, `running`, and `dead_letter` `gateway_trace_expand` jobs.

- [ ] **Step 3: Run formal qualification only after Step 2 passes**

Run: `python3 loadtest/run_capacity.py --base-url https://127.0.0.1:9443 --insecure --sessions 50 --rps 200 --warmup-seconds 120 --duration-seconds 900 --out reports/gateway-capacity.json`

Expected: formal report is retained with qualification threshold results and post-run outbox drain evidence is recorded separately.
