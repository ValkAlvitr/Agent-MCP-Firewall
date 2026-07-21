# Enterprise Gateway Productization Phase 3 Worker Design

## Goal

Turn the Phase 2 Worker process boundary into a durable, restart-safe scheduler
for SOC delivery, retention, evidence generation, backups, and optional Qdrant
reconciliation.

## Scheduling Model

The Worker polls PostgreSQL for due jobs. Each job has an idempotency key,
status, attempt count, next-attempt timestamp, lease owner, lease expiry, and a
bounded error code. Acquisition is an atomic `UPDATE ... WHERE` transition;
the handler runs outside the transaction, and completion verifies the lease
owner before changing state. Expired leases are reclaimable after a bounded
clock interval.

No message queue is introduced. PostgreSQL is the durable coordination system
for the first single-organization deployment.

## Job Classes

- SOC delivery: retry retryable HTTP outcomes with exponential backoff,
  idempotency keys, and terminal dead-letter state.
- Retention: delete or redact only records older than the configured retention
  period, with a dry-run report and bounded batches.
- Evidence: generate redacted, content-addressed evidence artifacts without raw
  credentials or sensitive arguments.
- Backup: run pre-upgrade/daily backup commands through an allowlisted adapter,
  verify the artifact, and retain the configured number of generations.
- Qdrant reconciliation: resume only from sealed recovery ledgers and never
  infer success from a missing or ambiguous remote response.

## Failure Semantics

Worker failure leaves the lease recoverable and does not block the Gateway
decision path. Duplicate execution is possible after lease expiry, so every
handler must be idempotent. Unknown errors use bounded `operation_failed` codes;
raw exceptions, credentials, URLs with query values, and policy contents are not
persisted.

## Acceptance

Tests must demonstrate two workers cannot acquire the same job, a crashed lease
can be reclaimed, retries survive restart, dead-letter transitions are stable,
and Qdrant/SOC operations do not duplicate effects. A 30-day retention dry run,
backup restore, and fault-injection report are required before production
qualification.
