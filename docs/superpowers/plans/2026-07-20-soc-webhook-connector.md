# SOC Webhook Connector Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver an offline-testable signed SOC webhook connector with bounded retries, idempotency, dead-letter persistence, and a loopback demo.

**Architecture:** Keep JSONL construction in `soc_export.py`. Add `soc_connector.py` for canonical payloads, HMAC signatures, delivery attempts, retry classification, and dead-letter transitions. Persist delivery state in the existing `AuditStore` SQLite database so restart/replay decisions are auditable without adding Console configuration UI.

**Tech Stack:** Python standard library (`hmac`, `hashlib`, `urllib`, `http.server`), SQLite via existing `AuditStore`, unittest, offline loopback HTTP server.

---

### Task 1: Define connector contract with failing tests

**Files:**
- Create: `tests/test_soc_connector.py`
- Modify: `traceguard/soc_export.py` only if a shared canonical serializer is needed

- [ ] **Step 1: Write tests** for deterministic JSON payload bytes, HMAC `sha256=` signature, stable idempotency key, successful delivery, retryable 5xx, non-retryable 4xx, and no secret in errors.
- [ ] **Step 2: Run `python -m unittest tests.test_soc_connector -v` and verify the new tests fail because the connector API does not exist.

### Task 2: Implement signed delivery and retry policy

**Files:**
- Create: `traceguard/soc_connector.py`
- Test: `tests/test_soc_connector.py`

- [ ] **Step 1: Implement `build_delivery_payload`, `sign_payload`, and `idempotency_key` with canonical compact JSON and HMAC-SHA256.
- [ ] **Step 2: Implement a transport-independent `deliver_event` API accepting an injected sender, retrying only 408/425/429/5xx up to a bounded attempt count.
- [ ] **Step 3: Add deterministic exponential backoff calculation with an injectable sleeper; never log or return the signing secret.
- [ ] **Step 4: Run connector tests and confirm all pass.

### Task 3: Add SQLite delivery ledger and dead-letter behavior

**Files:**
- Modify: `traceguard/store.py`
- Modify: `traceguard/soc_connector.py`
- Test: `tests/test_soc_connector.py`

- [ ] **Step 1: Add `soc_deliveries` with unique `(connector_id, idempotency_key)`, status, attempt count, response class, next retry time, and redacted error fields.
- [ ] **Step 2: Implement `DeliveryLedger` operations for claim, attempt recording, delivered, retry scheduled, and dead-letter transitions.
- [ ] **Step 3: Make already-delivered idempotency keys return a stable duplicate result without sending again.
- [ ] **Step 4: Test restart persistence, retry exhaustion, dead-letter records, and duplicate suppression.

### Task 4: Add loopback demo and evidence

**Files:**
- Create: `demo/scripts/54_soc_webhook_connector.sh`
- Create: `reports/soc-webhook-connector-eval.json`
- Modify: `demo/run_all_demos.sh` only through normal glob inclusion
- Test: `tests/test_soc_connector.py`

- [ ] **Step 1: Add a local HTTP loopback receiver that validates signature and idempotency, returns one retryable failure, then succeeds, and records a permanently failing event in dead-letter storage.
- [ ] **Step 2: Emit deterministic JSON evidence covering signature validation, retry count, duplicate suppression, and dead-letter status.
- [ ] **Step 3: Add tests that execute the demo without public network access and validate the report schema.

### Task 5: Final verification and archive refresh

**Files:**
- Modify: `HANDOFF_2026-07-20.md`
- Modify: `dist/traceguard-mcp-submission.tar.gz`
- Modify: `dist/traceguard-mcp-submission-audit.json`
- Modify: `dist/SHA256SUMS`

- [ ] **Step 1: Run focused connector tests, the full unit suite, `bash run_checks.sh`, and `git diff --check`.
- [ ] **Step 2: Update the handoff with actual counts and explicit offline/network boundaries.
- [ ] **Step 3: Run `bash package_submission.sh`, rewrite `dist/SHA256SUMS`, run clean-copy archive tests, and verify checksums.
