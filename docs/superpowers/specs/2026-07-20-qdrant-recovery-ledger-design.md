# Qdrant Recovery Ledger Design

## Goal

Persist Qdrant recovery state in the existing SQLite `AuditStore` so an interrupted
process can reconcile unfinished quarantine and review operations after restart.

This phase covers local persistent recovery reliability only. It does not add remote
Qdrant support, distributed locking, bounded query optimization, or Console UI.

## Current Boundary

`QdrantRecoveryExecutor` currently keeps `_RecoveryRecord` instances in process memory
and serializes access with an instance-level `RLock`. The code explicitly does not claim
cross-process transactionality. The new ledger preserves that boundary: SQLite gives
durable local state and uniqueness, while Qdrant conditional reads/writes remain the
source of truth for point ownership and content.

## Data Model

Add a `qdrant_recovery_ledger` table to `AuditStore` with:

- `migration_id` primary key;
- validated UUID `point_id`, plus active and quarantine collection names;
- hashed point identity, original vector/payload commitments, expected quarantine
  commitments, reason hash, evidence hash;
- current recovery state and requested/completed action;
- review verification flag and integrity seal;
- attempt count, last error code, created/updated timestamps.

The ledger stores no raw chunk text, source URI, tool arguments, token, or prompt
content. `point_id` is accepted only as a canonical UUID and is never rendered in
public evidence; externally rendered evidence uses `point_id_hash`, other commitments,
and allowlisted enum values.

## State Flow

Each mutation writes the ledger at the same logical boundary as the existing recovery
operation:

```text
copy_pending
  -> copy_verified_delete_pending
  -> quarantined
  -> restored | deleted
```

Ambiguous backend results remain pending or become `failed_closed` according to the
existing error taxonomy. Repeated calls are idempotent by `migration_id` and commitment
checks; a replacement point or ownership mismatch cannot be deleted or overwritten.

## Restart Reconciliation

`reconcile_pending_recoveries()` loads only unfinished ledger rows. For each row it:

1. Reads active and quarantine points using the recorded validated point identity.
2. Verifies vector and payload commitments before any mutation.
3. Marks a fully verified quarantine as `quarantined` when active is absent.
4. Continues a conditional active delete only when the active point matches the original
   commitments.
5. Marks replacement or ownership mismatch as `failed_closed`.
6. Preserves a pending state with a safe retryable error when the backend is unavailable.

The method is serialized by the existing instance lock. SQLite uniqueness and sealed
records prevent duplicate local records, but this phase makes no distributed lease or
cross-process transaction claim.

## Error Handling

Only stable error codes are persisted. Raw backend exception strings are reduced to
bounded safe categories. Reconciliation fails closed on integrity, ownership, or
commitment mismatch, and remains retryable on temporary backend unavailability.

## Verification

Tests must cover:

- ledger creation and seal validation;
- restart loading of a delete-pending migration;
- successful reconciliation of verified quarantine;
- active replacement conflict and no unintended delete;
- backend failure preserving retryable pending state;
- idempotent review/reconciliation;
- absence of raw text, source URI, credentials, and private paths in ledger/evidence.

Acceptance requires the existing Qdrant recovery suite to remain green, new restart
tests to pass offline against local persistent Qdrant, and archive/checksum reproducibility
to remain unchanged except for the new committed evidence or tests.
