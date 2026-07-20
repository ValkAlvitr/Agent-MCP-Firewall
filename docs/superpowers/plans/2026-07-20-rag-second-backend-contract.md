# RAG Second Backend Contract Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a deterministic in-memory `RAGConnector` test backend and run shared connector behavior contracts against it and the local Qdrant backend.

**Architecture:** Keep the in-memory backend in test support code so production behavior and recovery state remain unchanged. Parameterize behavior-oriented tests with backend factories while retaining value-object and hashing tests as backend-independent tests. Reuse the existing validation, embedding, identity, and error conventions.

**Tech Stack:** Python 3.11, `unittest`, Qdrant local client, existing `traceguard.rag_connector` domain types and helpers.

---

### Task 1: Map and isolate the shared connector contract

**Files:**
- Modify: `tests/test_rag_connector.py`
- Test: `tests/test_rag_connector.py`

- [ ] **Step 1: Identify backend-independent tests**

Keep the frozen dataclass, stable UUID, canonical hash, embedding, scalar validation, immutable snapshot, and hostile-subclass tests on the existing backend-independent test class. Do not instantiate a connector in these tests.

- [ ] **Step 2: Add a backend factory contract skeleton**

Create a small contract test class whose `setUp` receives a backend factory through a subclass attribute and creates a temporary collection. Use the existing `tempfile.TemporaryDirectory` pattern from `tests/test_qdrant_recovery.py` for the local backend.

- [ ] **Step 3: Add failing shared behavior tests**

Cover the operations in the protocol with explicit assertions:

```python
connector.ensure_collection("contract", vector_size=8, distance="cosine")
ids = connector.ingest("contract", chunks)
assert len(ids) == len(chunks)
assert connector.count("contract") == len(chunks)
assert connector.get_point("contract", ids[0]) is not None
hits = connector.retrieve("contract", "alpha", limit=1)
assert len(hits) == 1
connector.delete_point("contract", ids[0])
assert connector.get_point("contract", ids[0]) is None
assert connector.count("contract") == len(chunks) - 1
```

Add tests for duplicate identity rejection, bounded `limit`, deterministic `(-score, point_id)` ordering, upsert replacement, and collection isolation. Run the new tests before adding the backend; they must fail because the factory/backend support is absent.

- [ ] **Step 4: Commit the contract test extraction**

Run `python -m unittest tests.test_rag_connector -v` and commit only the test refactor and new failing contract tests:

```bash
git add tests/test_rag_connector.py
git commit -m "test: define rag connector backend contract"
```

### Task 2: Implement the deterministic in-memory backend

**Files:**
- Create: `tests/support/in_memory_rag_connector.py`
- Create: `tests/support/__init__.py` if the test support package does not exist
- Test: `tests/test_rag_connector.py`

- [ ] **Step 1: Define collection and point state**

Use private dictionaries keyed by exact collection name. Store collection schema as `(vector_size, distance)` and points as `dict[str, StoredPoint]`. The constructor accepts `vector_size`, `distance`, and an optional embedding object with a callable `embed` method, matching the local connector setup needed by tests.

- [ ] **Step 2: Implement collection validation**

`ensure_collection` creates a missing collection and accepts an existing collection only when size and distance match. Reject invalid schemas with `QdrantRecoveryError("collection_schema_mismatch")`, matching the local connector.

- [ ] **Step 3: Implement ingest and lifecycle methods**

Validate chunks, derive `stable_point_id`, calculate the same vector and payload hashes as the local connector, reject any existing point ID with `QdrantRecoveryError("duplicate_identity")` before mutating state, and implement `get_point`, `upsert_point`, `delete_point`, and `count` with `QdrantRecoveryError("collection_missing")` checks.

- [ ] **Step 4: Implement bounded deterministic retrieval**

Validate the query and limit, embed the query with the configured embedder, calculate cosine scores against stored vectors, construct `RetrievalHit` values from stored payload fields, sort using `(-score, point_id)`, and return at most `limit` results. Do not expose raw payloads in errors.

- [ ] **Step 5: Run the focused contract tests**

Run `python -m unittest tests.test_rag_connector -v`. Expected result: all backend-independent and both backend contract tests pass.

- [ ] **Step 6: Commit the in-memory backend**

```bash
git add tests/support tests/test_rag_connector.py
git commit -m "test: add deterministic in-memory rag backend"
```

### Task 3: Verify parity and failure boundaries

**Files:**
- Modify: `tests/test_rag_connector.py`
- Test: `tests/test_rag_connector.py`

- [ ] **Step 1: Add parity assertions**

Run the same chunks and queries through both factories and assert equal point IDs, hit IDs, hit scores, content hashes, metadata hashes, and bounded result counts. Use fixed test strings and no secret-like values.

- [ ] **Step 2: Add lifecycle isolation tests**

Create two collections, insert distinct chunks, delete from one, and assert the other remains unchanged. Create a fresh in-memory connector and assert it starts empty.

- [ ] **Step 3: Verify remote scope is absent**

Add a test or module comment documenting that the in-memory factory never reads environment variables or creates network clients. Do not add endpoint or credential fixtures.

- [ ] **Step 4: Run focused and recovery suites**

Run:

```bash
python -m unittest tests.test_rag_connector tests.test_qdrant_recovery tests.test_rag_recovery_evidence
git diff --check
```

Expected result: the focused suites pass and `git diff --check` produces no output. Any pre-existing full-suite failure must be recorded as a baseline and must not gain new failures.

- [ ] **Step 5: Commit parity coverage**

```bash
git add tests/test_rag_connector.py
git commit -m "test: verify rag backend contract parity"
```

### Task 4: Update handoff evidence and run the full checks

**Files:**
- Modify: `HANDOFF_2026-07-20.md`
- Modify: `docs/handoff_record.md`
- Test: `tests/test_submission_docs.py`

- [ ] **Step 1: Record the second-backend result**

Document the in-memory contract coverage, exact focused test command, result count, and the explicit limitation that remote Qdrant remains unverified. Do not include endpoint, token, or environment-file content.

- [ ] **Step 2: Update checksum/archive metadata for changed packaged files**

Follow the existing handoff/archive manifest procedure and update only entries affected by the new design, tests, and handoff records.

- [ ] **Step 3: Run complete verification**

Run the repository’s documented full check command, then run `python -m unittest tests.test_submission_docs -v` and `git diff --check`. Expected result: documentation checks pass, no whitespace errors remain, and the full-check exit status is compared with the recorded baseline rather than assumed to be green.

- [ ] **Step 4: Commit the handoff update**

Preserve unrelated user changes in the handoff files and commit only the lines required for this feature:

```bash
git add HANDOFF_2026-07-20.md docs/handoff_record.md tests/test_submission_docs.py
git commit -m "docs: record rag backend contract evidence"
```
