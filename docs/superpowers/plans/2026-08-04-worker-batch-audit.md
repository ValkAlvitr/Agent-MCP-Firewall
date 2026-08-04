# Worker Batch Audit Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Batch durable trace expansion leases and audit writes without weakening per-job completion or retry safety.

**Architecture:** Primary PostgreSQL leases up to 32 jobs atomically; audit PostgreSQL writes their mirrors/events in one transaction; only a successful audit commit permits primary job completion. Existing individual processing remains for unsupported jobs and handler failures.

**Tech Stack:** Python 3, PostgreSQL, SQLite contract tests, unittest.

---

### Task 1: Add Bounded Batch Lease and Completion Contracts

**Files:** `traceguard/store_protocol.py`, `traceguard/store.py`, `traceguard/postgres_store.py`, `tests/test_worker_jobs.py`, `tests/support/store_contract.py`

- [ ] Write failing tests that enqueue three jobs, claim two with `claim_worker_jobs(worker_id="a", limit=2, now=1)`, assert unique IDs/status `running`, then assert `complete_worker_jobs(ids, worker_id="a") == 2` and a different owner completes zero.
- [ ] Run `python -m unittest tests.test_worker_jobs tests.test_store_backends -v`; expect missing methods.
- [ ] Add protocol signatures:

```python
def claim_worker_jobs(self, *, worker_id: str, limit: int, now: float | None = None, lease_seconds: float = 60.0) -> list[dict[str, Any]]: ...
def complete_worker_jobs(self, job_ids: list[str], *, worker_id: str) -> int: ...
```

Implement PostgreSQL selection with `FOR UPDATE SKIP LOCKED LIMIT %s`, per-row running transition, and one completion update constrained by `id = ANY(%s)`, `status='running'`, and owner. Implement SQLite with a bounded selected ID list in its existing transaction model. Reject nonpositive limits and return empty list for no jobs.
- [ ] Re-run the focused tests; expect PASS.
- [ ] Commit: `git commit -am "feat: add batched worker leases"`.

### Task 2: Add Atomic Batch Audit Writer

**Files:** `traceguard/postgres_store.py`, `tests/test_postgres_store_unit.py`

- [ ] Write a failing fake-connection test for `write_outbox_traces_batch` with two rows, asserting one transaction, two session INSERTs, all event INSERTs, and `ON CONFLICT` event idempotency.
- [ ] Run `python -m unittest tests.test_postgres_store_unit -v`; expect missing method.
- [ ] Implement:

```python
def write_outbox_traces_batch(self, rows):
    with self.transaction() as cursor:
        for row in rows:
            cursor.execute("INSERT INTO audit_sessions ... ON CONFLICT (id) DO NOTHING", (...,))
            for event in row["events"]:
                cursor.execute("INSERT INTO audit_events ... ON CONFLICT (outbox_event_id) WHERE outbox_event_id IS NOT NULL DO NOTHING", (...,))
```

Use only session ID, kind, name, and events already present in jobs; do not log or return payloads.
- [ ] Re-run unit test; expect PASS.
- [ ] Commit: `git commit -am "feat: batch audit trace writes"`.

### Task 3: Use Batch Fast Path in Worker Scheduler

**Files:** `traceguard/service.py`, `traceguard/cli.py`, `tests/test_service_entrypoints.py`

- [ ] Write failing tests where two `gateway_trace_expand` jobs are claimed, one injected batch handler receives both, and successful return calls `complete_worker_jobs` once; a raised batch handler exception must call no completion method.
- [ ] Run `python -m unittest tests.test_service_entrypoints -v`; expect failure.
- [ ] Add optional `batch_handlers: dict[str, Callable[[list[dict]], None]]` and `batch_size: int = 32` to `DurableWorkerScheduler`. In `run_until_idle`, claim an eligible batch, run its batch handler, complete only after it returns, then refresh gauges. On batch exception leave leases running for expiry/retry. Keep `run_once` for individual unsupported and legacy handlers.
- [ ] In `_worker`, provide a `gateway_trace_expand` batch handler that decodes payloads and calls `audit_store.write_outbox_traces_batch`; preserve the individual handler for compatibility.
- [ ] Re-run focused tests; expect PASS.
- [ ] Commit: `git commit -am "feat: batch gateway trace expansion"`.

### Task 4: Verify Throughput and Requalify

**Files:** `实验准备.md`, `reports/gateway-capacity.json`, `reports/phase6-qualification-status.json`

- [ ] Run the complete selected regression suite and `docker compose config --quiet`; expect all unit tests pass and only optional PostgreSQL integration skips.
- [ ] Rebuild and run 12 Workers against the 160-connection PostgreSQL configuration. Confirm global snapshot command works and sample two snapshots 20 seconds apart; backlog must fall before a new workload.
- [ ] Run a bounded 200 RPS smoke with `--max-in-flight 200` and `TRACEGUARD_WORKER_BACKLOG_COMMAND='docker compose -p traceguard-requal-scaled-clean exec -T traceguard-worker traceguard worker-backlog-snapshot'`; require `instrumented` status and non-growing backlog.
- [ ] Only after smoke, run the formal 50-session 200-RPS 120-second warm-up plus 900-second measurement, write `reports/gateway-capacity.json`, verify all criteria and global snapshot, then update qualification status and commit evidence.
