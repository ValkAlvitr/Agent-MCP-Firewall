# Worker Batch Audit Design

## Goal

Raise durable `gateway_trace_expand` consumption throughput beyond the 200 jobs/s qualification input while preserving full audit events, exclusive leases, retry safety, and idempotent event insertion.

## Batch Lease Contract

The primary store gains `claim_worker_jobs(worker_id, limit, now, lease_seconds)`. PostgreSQL selects due pending jobs using `FOR UPDATE SKIP LOCKED` in one transaction, marks each row running with the same worker owner and lease expiry, and returns the claimed rows. SQLite provides equivalent bounded behavior for its single-writer test contract. A batch limit must be positive; the initial Worker default is 32.

## Batch Audit Transaction

The audit store gains `write_outbox_traces_batch(rows)`. Each row supplies the existing session ID and event list. The method writes all session mirrors and events in one audit PostgreSQL transaction, retaining existing `ON CONFLICT` idempotency on outbox event IDs. It emits no payloads, job IDs, DSNs, or credentials outside the database boundary.

## Completion and Failure

After the audit transaction commits, the primary store completes every matching leased job in a bounded batch update scoped by job ID, `running` status, and worker owner. If the audit transaction fails, no job is completed. Leases expire and follow the existing retry/backoff policy. Unsupported job types and handler failures retain the existing individual dead-letter or retry paths and do not join the batch audit fast path.

## Scheduler

`DurableWorkerScheduler.run_until_idle()` first claims up to 32 supported `gateway_trace_expand` jobs and processes them through the batch path. It records per-job completion/retry metrics with the existing bounded labels and refreshes backlog metrics after each batch. It falls back to the existing one-job handler flow when no batch handler applies.

## Verification

Tests cover exclusive batch claims, one audit transaction for multiple traces, duplicate/idempotent event behavior, audit failure causing zero primary completions, and mixed unsupported jobs retaining their individual behavior. Qualification runs 12 Worker replicas, verifies backlog falls under smoke load, then re-runs the required formal workload with global snapshot evidence.
