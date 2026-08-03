# Enterprise Gateway Productization Phase 3 Plan

### Task 1: Add durable worker job schema

- Add immutable PostgreSQL migration for job records, leases, attempts, and
  bounded error fields.
- Add Store protocol methods for enqueue, claim, heartbeat, complete, retry,
  dead-letter, and reclaim operations.
- Add SQLite parity support for deterministic local tests.

### Task 2: Implement scheduler and lease lifecycle

- Replace the no-op Worker scheduler with bounded polling.
- Use atomic claim predicates and database row locks.
- Handle SIGTERM by stopping new claims while allowing the current handler to
  finish within a deadline.
- Add two-worker race, crash/reclaim, and restart tests.

### Task 3: Implement SOC and Qdrant handlers

- Move SOC retry delivery behind durable jobs and preserve idempotency keys.
- Resume Qdrant recovery only after seal and commitment verification.
- Add dead-letter and failed-closed evidence for non-retryable failures.

### Task 4: Implement retention, evidence, and backup handlers

- Add bounded retention batches and redacted dry-run reports.
- Generate content-addressed evidence artifacts with atomic publication.
- Add backup command allowlisting, checksum verification, retention, and
  restore smoke tests.

### Task 5: Fault and restart qualification

- Stop and restart Worker, PostgreSQL, SOC receiver, and optional Qdrant during
  active jobs.
- Verify no duplicate terminal effects and no lost pending work.
- Record safe JSON evidence without credentials or raw policy content.

### Task 6: Release handoff

- Update deployment and handoff documents with scheduling, backup, and recovery
  prerequisites.
- Run full offline tests, PostgreSQL integration tests, and restore evidence.
- Keep capacity/SLO claims separate until the Phase 4 observability and Phase 6
  qualification programs are complete.
