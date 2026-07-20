# Qdrant Recovery Ledger Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Persist Qdrant recovery migrations in the existing SQLite audit database and reconcile unfinished operations after process restart.

**Architecture:** Add a sealed `qdrant_recovery_ledger` table and focused `AuditStore` CRUD methods. `QdrantRecoveryExecutor` will mirror its in-memory record at state boundaries and expose reconciliation that validates Qdrant commitments before any conditional mutation. Existing instance locking remains; the implementation makes no distributed transaction claim.

**Tech Stack:** Python 3.10+, SQLite, existing `AuditStore`, local persistent Qdrant, unittest.

---

### Task 1: Add ledger persistence contract

**Files:**
- Modify: `tests/test_store.py`
- Modify: `traceguard/store.py`

- [ ] **Step 1: Write failing tests** for creating a ledger record, loading it after closing/reopening `AuditStore`, updating state/attempt/error, enforcing one row per `migration_id`, and rejecting a changed seal.
- [ ] **Step 2: Run `python -m unittest tests.test_store -v` and verify the new tests fail because the ledger API/table is absent.
- [ ] **Step 3: Add `qdrant_recovery_ledger` schema with migration id primary key, validated UUID `point_id`, commitment columns, state/action fields, seal, attempt/error fields, and timestamps.
- [ ] **Step 4: Add `create_qdrant_recovery_ledger`, `get_qdrant_recovery_ledger`, `update_qdrant_recovery_ledger`, and `list_pending_qdrant_recovery_ledgers`; persist bounded safe error codes only.
- [ ] **Step 5: Run the store tests and confirm they pass.

### Task 2: Mirror executor state into the ledger

**Files:**
- Modify: `tests/test_qdrant_recovery.py`
- Modify: `traceguard/qdrant_recovery.py`

- [ ] **Step 1: Add a failing test that quarantines a point with an injected pending delete, closes the executor, reopens it with the same `AuditStore`, and observes the persisted `copy_verified_delete_pending` record.
- [ ] **Step 2: Run the focused test and verify it fails because executor state is currently memory-only.
- [ ] **Step 3: Inject an optional `AuditStore` into `QdrantRecoveryExecutor`; on creation and every state transition, write only validated commitments and safe status data to the ledger.
- [ ] **Step 4: Preserve existing in-memory behavior when no store is supplied, so existing connector-only tests remain compatible.
- [ ] **Step 5: Run the focused Qdrant recovery tests and confirm they pass.

### Task 3: Implement restart reconciliation

**Files:**
- Modify: `tests/test_qdrant_recovery.py`
- Modify: `traceguard/qdrant_recovery.py`

- [ ] **Step 1: Add failing tests for verified quarantine convergence, active replacement ownership conflict, backend read failure retaining pending state, and repeated reconciliation being idempotent.
- [ ] **Step 2: Run those tests and verify they fail before reconciliation exists.
- [ ] **Step 3: Implement `reconcile_pending_recoveries()` under the existing `RLock`; load pending rows, validate seals and commitments, inspect active/quarantine points, and transition only through existing recovery states.
- [ ] **Step 4: Use conditional delete only when the active point matches the original vector/payload commitments; mark mismatches `failed_closed` and backend failures retryable.
- [ ] **Step 5: Run all Qdrant recovery tests and confirm no replacement point is deleted.

### Task 4: Add recovery ledger evidence and documentation

**Files:**
- Modify: `tests/test_rag_recovery_evidence.py`
- Modify: `traceguard/rag_recovery_evidence.py` only if the existing evidence renderer needs a safe ledger summary
- Modify: `HANDOFF_2026-07-20.md`

- [ ] **Step 1: Add tests asserting the ledger summary contains only hashes, enums, counts, and safe error codes, never chunk text, source URI, credentials, or private paths.
- [ ] **Step 2: Add the minimal evidence fields and update the handoff with local persistence/restart coverage and the retained non-distributed boundary.
- [ ] **Step 3: Run focused evidence and documentation tests.

### Task 5: Final verification and archive refresh

**Files:**
- Modify: `dist/traceguard-mcp-submission.tar.gz`
- Modify: `dist/traceguard-mcp-submission-audit.json`
- Modify: `dist/SHA256SUMS`

- [ ] **Step 1: Run `python -m unittest discover -s tests`, `bash run_checks.sh`, and `git diff --check`.
- [ ] **Step 2: Run `bash package_submission.sh`, rewrite `dist/SHA256SUMS`, and run clean-copy archive and checksum tests.
- [ ] **Step 3: Verify the final ledger evidence is deterministic and the archive has no forbidden runtime state.
