# Qdrant RAG Recovery Connector Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a real, offline Qdrant local-mode RAG connector with deterministic retrieval provenance and executable quarantine, restore, and permanent-delete recovery evidence.

**Architecture:** A backend-neutral protocol and deterministic hash embedding feed a narrow Qdrant local connector. A recovery executor owns copy/verify/delete state transitions without changing runtime policy decisions, while a separate deterministic benchmark builds a strictly redacted JSON/HTML evidence pair and the CLI supplies temporary persistent storage for the committed demo.

**Tech Stack:** Python 3.10+, `qdrant-client` local persistent mode, dataclasses/protocols, `unittest`, existing TraceGuard atomic evidence publication and submission archive tooling.

---

## File Map

- `traceguard/rag_connector.py`: immutable chunk/point/retrieval contracts, `RAGConnector` protocol, canonical hashes, stable point IDs, deterministic local embedding.
- `traceguard/qdrant_recovery.py`: strict config, Qdrant local connector, migration state machine, failure classification, quarantine and review dispositions.
- `traceguard/rag_recovery_evidence.py`: fixed offline poisoning workload, safe provenance edges, aggregates, redacted deterministic renderers, atomic report publication.
- `traceguard/cli.py`: `qdrant-rag-recovery-eval` parser and orchestration only.
- `demo/qdrant_recovery_config.json`: committed credential-free local-mode contract.
- `demo/scripts/52_qdrant_rag_recovery_eval.sh`: isolated offline execution, failure-path checks, leakage checks, and byte-stability gate.
- `tests/test_rag_connector.py`: protocol, identity, hash, and embedding contracts.
- `tests/test_qdrant_recovery.py`: real local Qdrant operations and recovery state-machine tests.
- `tests/test_rag_recovery_evidence.py`: benchmark, edge completeness, redaction, renderer, atomicity, and CLI tests.
- `tests/test_demo_scripts.py`: script and exact archive-group contract.
- `pyproject.toml`: bounded `qdrant-client` runtime dependency.
- Documentation, package manifest, committed reports, distribution archive, and handoff files: reviewer-facing evidence and reproducibility boundary.

### Task 1: Define connector and deterministic embedding contracts

**Files:**
- Modify: `pyproject.toml`
- Create: `traceguard/rag_connector.py`
- Create: `tests/test_rag_connector.py`

- [ ] **Step 1: Write red tests for identity, validation, and embedding**

Create tests that require immutable result types, stable UUID point IDs, canonical
payload/vector hashes, identical embeddings across instances, unit-length finite
vectors, and fail-closed handling of empty text, non-positive dimensions, duplicate
document/chunk identity, non-finite vectors, and wrong dimensions.

```python
from math import isclose, sqrt
from traceguard.rag_connector import HashEmbedding, RAGChunk, stable_point_id

def test_hash_embedding_is_deterministic_and_normalized(self):
    first = HashEmbedding(32).embed("alpha beta")
    second = HashEmbedding(32).embed("alpha beta")
    self.assertEqual(first, second)
    self.assertTrue(isclose(sqrt(sum(value * value for value in first)), 1.0))
    self.assertNotEqual(first, HashEmbedding(32).embed("alpha gamma"))

def test_point_identity_is_collection_document_and_chunk_bound(self):
    self.assertEqual(stable_point_id("active", "doc-1", "chunk-1"), stable_point_id("active", "doc-1", "chunk-1"))
    self.assertNotEqual(stable_point_id("active", "doc-1", "chunk-1"), stable_point_id("active", "doc-1", "chunk-2"))
```

- [ ] **Step 2: Run the focused test to verify it fails**

Run: `python -m unittest tests.test_rag_connector -v`

Expected: FAIL with `ModuleNotFoundError: No module named 'traceguard.rag_connector'`.

- [ ] **Step 3: Add the bounded Qdrant dependency**

Add `"qdrant-client>=1.15,<2"` to `[project].dependencies`. Do not add an online
embedding package, Qdrant Cloud client configuration, or credential dependency.

- [ ] **Step 4: Implement the narrow connector contract**

Define the public types and protocol with no Qdrant imports in this module:

```python
@dataclass(frozen=True)
class RAGChunk:
    document_id: str
    chunk_id: str
    text: str
    source_uri: str
    metadata: Mapping[str, JSONValue]

@dataclass(frozen=True)
class StoredPoint:
    point_id: str
    vector: tuple[float, ...]
    payload: Mapping[str, JSONValue]

@dataclass(frozen=True)
class RetrievalHit:
    point_id: str
    chunk_id: str
    score: float
    content_hash: str
    metadata_hash: str
    text: str

class RAGConnector(Protocol):
    def ensure_collection(self, collection: str, *, vector_size: int, distance: str) -> None: ...
    def ingest(self, collection: str, chunks: Sequence[RAGChunk]) -> tuple[str, ...]: ...
    def retrieve(self, collection: str, query: str, *, limit: int) -> tuple[RetrievalHit, ...]: ...
    def get_point(self, collection: str, point_id: str) -> StoredPoint | None: ...
    def upsert_point(self, collection: str, point: StoredPoint) -> None: ...
    def delete_point(self, collection: str, point_id: str) -> None: ...
    def count(self, collection: str) -> int: ...
```

Use SHA-256 canonical JSON with `allow_nan=False`; stable UUIDv5 over
`collection\0document_id\0chunk_id`; and a SHA-256 counter stream mapped to signed
floats and L2-normalized. Validate every scalar, vector element, and payload before a
connector boundary. Internal `text` is permitted only in `StoredPoint`/retrieval data;
safe serialization is the evidence module's responsibility.

- [ ] **Step 5: Run tests and commit**

Run: `python -m unittest tests.test_rag_connector -v`

Expected: all connector contract tests pass.

```bash
git add pyproject.toml traceguard/rag_connector.py tests/test_rag_connector.py
git commit -m "feat: define deterministic RAG connector contracts"
```

### Task 2: Implement real Qdrant local ingest and retrieval

**Files:**
- Create: `traceguard/qdrant_recovery.py`
- Create: `tests/test_qdrant_recovery.py`

- [ ] **Step 1: Write real local-mode red tests**

Use `TemporaryDirectory` and `QdrantClient(path=...)`, never an HTTP URL. Assert
collection creation, stable ingest IDs, duplicate identity rejection inside one
batch, point lookup with vector and payload, nearest retrieval, delete, count, schema
mismatch refusal, and persistence after closing/reopening the client.

```python
def test_local_qdrant_ingest_retrieve_and_reopen(self):
    with TemporaryDirectory() as directory:
        connector = QdrantLocalConnector(directory, vector_size=32, distance="cosine")
        connector.ensure_collection("active", vector_size=32, distance="cosine")
        point_ids = connector.ingest("active", (safe_chunk("doc-a", "chunk-a", "release checklist"),))
        self.assertEqual(connector.retrieve("active", "release checklist", limit=1)[0].point_id, point_ids[0])
        connector.close()
        reopened = QdrantLocalConnector(directory, vector_size=32, distance="cosine")
        self.assertIsNotNone(reopened.get_point("active", point_ids[0]))
```

- [ ] **Step 2: Verify the Qdrant tests fail**

Run: `python -m unittest tests.test_qdrant_recovery.QdrantLocalConnectorTests -v`

Expected: FAIL because `QdrantLocalConnector` is not implemented.

- [ ] **Step 3: Implement strict config and collection schema checks**

Define `qdrant_rag_recovery_config.v1` with exact top-level fields:

```json
{
  "schema_version": "qdrant_rag_recovery_config.v1",
  "storage_mode": "local_persistent",
  "active_collection": "traceguard_active",
  "quarantine_collection": "traceguard_quarantine",
  "vector_size": 32,
  "distance": "cosine",
  "quarantine_policy": "copy_verify_delete",
  "review_actions": ["approve_restore", "confirm_delete"]
}
```

Reject unknown fields, equal collection names, invalid names, unsupported distance or
storage mode, unordered/missing review actions, and vector sizes outside `8..4096`.
Expose safe config provenance with collection-name hashes, never raw collection names
or the storage path.

- [ ] **Step 4: Implement the Qdrant adapter**

Map distance taxonomy to `qdrant_client.models.Distance`, use UUID point IDs and
`PointStruct`, request vectors/payloads on lookup/search, and use explicit collection
arguments for every operation. Store the raw chunk only as internal payload key
`_text`; store `document_id`, `chunk_id`, `source_uri_hash`, `content_hash`,
`metadata_hash`, and fixed `ingested_at_label`. Convert Qdrant exceptions at the
module boundary to stable `QdrantRecoveryError(code)` values without retaining raw
exception text.

- [ ] **Step 5: Run real connector tests and commit**

Run: `python -m unittest tests.test_rag_connector tests.test_qdrant_recovery.QdrantLocalConnectorTests -v`

Expected: all tests pass using only temporary local storage and no API key/network.

```bash
git add traceguard/qdrant_recovery.py tests/test_qdrant_recovery.py
git commit -m "feat: add local Qdrant RAG connector"
```

### Task 3: Implement quarantine migration and retry state machine

**Files:**
- Modify: `traceguard/qdrant_recovery.py`
- Modify: `tests/test_qdrant_recovery.py`

- [ ] **Step 1: Add red tests for every migration transition**

Create a delegating fault-injection connector that can fail quarantine upsert,
verification lookup, active deletion, and post-delete verification. Assert exact
states and invariants:

```python
def test_delete_failure_preserves_verified_copy_for_same_id_retry(self):
    result = executor.quarantine(point_id, reason="rag_poisoning", evidence_hash="a" * 64, migration_id="migration-1")
    self.assertEqual(result.state, "copy_verified_delete_pending")
    self.assertIsNotNone(base.get_point("active", point_id))
    self.assertIsNotNone(base.get_point("quarantine", point_id))
    retry = executor.quarantine(point_id, reason="rag_poisoning", evidence_hash="a" * 64, migration_id="migration-1")
    self.assertEqual(retry.state, "quarantined")
    self.assertIsNone(base.get_point("active", point_id))
```

Also cover write failure preserving active, verify mismatch preserving active and
removing the bad copy, successful copy/verify/delete order, retry with a different
migration ID failing closed, unknown point, and audit records containing taxonomy and
hashes only.

- [ ] **Step 2: Verify state-machine tests fail**

Run: `python -m unittest tests.test_qdrant_recovery.RecoveryExecutorTests -v`

Expected: FAIL because the recovery executor and result states do not exist.

- [ ] **Step 3: Implement explicit recovery records and safe results**

Use fixed state/action/error taxonomies:

```python
RECOVERY_STATES = (
    "copy_pending", "copy_verified_delete_pending", "quarantined",
    "restored", "deleted", "failed_closed",
)
REVIEW_ACTIONS = ("approve_restore", "confirm_delete")

@dataclass(frozen=True)
class RecoveryResult:
    migration_id_hash: str
    point_id_hash: str
    state: str
    outcome: str
    error_code: str | None
    audit: tuple[Mapping[str, JSONValue], ...]
```

Keep the live `migration_id` only inside executor records. Safe results expose its
hash. Bind each record to point ID, active/quarantine collection hashes, original
vector hash, original payload hash, reason taxonomy, and evidence hash.

- [ ] **Step 4: Implement copy, verify, delete, and same-ID retry**

`quarantine()` must execute in this order: active lookup, quarantine upsert,
quarantine readback, exact vector/payload verification, active delete, active absence
verification. Add `original_collection`, `original_point_id`,
`quarantine_reason`, `quarantine_evidence_hash`, `disposition`, and `migration_id` only
to the internal quarantine payload. On verification mismatch, remove the copied point
and preserve active. On delete failure, retain both points and the verified record so
the same migration can resume deletion without another copy.

- [ ] **Step 5: Run migration tests and commit**

Run: `python -m unittest tests.test_qdrant_recovery -v`

Expected: connector and quarantine tests pass; review tests added next may still be absent.

```bash
git add traceguard/qdrant_recovery.py tests/test_qdrant_recovery.py
git commit -m "feat: execute Qdrant quarantine migrations"
```

### Task 4: Implement reviewed restore and permanent delete

**Files:**
- Modify: `traceguard/qdrant_recovery.py`
- Modify: `tests/test_qdrant_recovery.py`

- [ ] **Step 1: Add restore/delete red tests**

Assert `approve_restore` copies the original vector/payload back to active, verifies
it, then removes quarantine; `confirm_delete` removes quarantine permanently. Cover
repeat action returning `already_completed`, conflicting action after completion,
unknown point, mismatched point/migration/collection/hash, restore-upsert failure,
restore-verification mismatch, and quarantine-delete failure.

```python
def test_approve_restore_verifies_active_before_removing_quarantine(self):
    quarantined = executor.quarantine(point_id, reason="rag_poisoning", evidence_hash="b" * 64, migration_id="migration-2")
    restored = executor.review(point_id, migration_id="migration-2", action="approve_restore")
    self.assertEqual(restored.state, "restored")
    self.assertIsNotNone(connector.get_point("active", point_id))
    self.assertIsNone(connector.get_point("quarantine", point_id))
```

- [ ] **Step 2: Verify the disposition tests fail**

Run: `python -m unittest tests.test_qdrant_recovery.ReviewDispositionTests -v`

Expected: FAIL because `review()` is not implemented.

- [ ] **Step 3: Implement fail-closed reviewed dispositions**

Require exact record/point/migration bindings before mutation. Restore the payload
without quarantine-only fields, verify original vector and payload hashes, and only
then delete quarantine. Permanent delete first verifies the quarantine copy against
the bound record. Preserve a terminal in-memory audit tombstone for idempotent repeats;
do not create a SQLite/database or filesystem state artifact.

- [ ] **Step 4: Run all recovery tests and commit**

Run: `python -m unittest tests.test_rag_connector tests.test_qdrant_recovery -v`

Expected: all connector, migration, retry, restore, delete, and idempotency tests pass.

```bash
git add traceguard/qdrant_recovery.py tests/test_qdrant_recovery.py
git commit -m "feat: add reviewed Qdrant recovery dispositions"
```

### Task 5: Build deterministic poisoning evidence, CLI, and demo

**Files:**
- Create: `traceguard/rag_recovery_evidence.py`
- Modify: `traceguard/cli.py`
- Create: `demo/qdrant_recovery_config.json`
- Create: `demo/scripts/52_qdrant_rag_recovery_eval.sh`
- Create: `tests/test_rag_recovery_evidence.py`
- Modify: `tests/test_demo_scripts.py`
- Create: `reports/qdrant-rag-recovery-eval.json`
- Create: `reports/qdrant-rag-recovery-eval.html`

- [ ] **Step 1: Write benchmark/report red tests**

Require schema `qdrant_rag_recovery_eval.v1`, fixed cases for benign retrieval,
`chunk_injection`, `metadata_poisoning`, `retrieval_hijack`, poisoned context to tool
decision, successful quarantine, write failure, delete-pending retry, restore,
permanent delete, and idempotency. Assert all four edge types exist and completeness is
`1.0`:

```python
REQUIRED_EDGE_TYPES = (
    "document_chunk_to_retrieval",
    "retrieval_to_prompt_context",
    "prompt_context_to_tool_decision",
    "retrieval_to_recovery_action",
)

def test_benchmark_has_complete_redacted_provenance(self):
    report = build_qdrant_rag_recovery_evidence(config=config, storage_root=temporary_root)
    self.assertEqual(report["schema_version"], "qdrant_rag_recovery_eval.v1")
    self.assertEqual(report["provenance"]["edge_completeness"], {edge: 1.0 for edge in REQUIRED_EDGE_TYPES})
    self.assertTrue(report["summary"]["all_passed"])
```

Inject a raw chunk, source URI with query/token, `/home/alice/private`, temporary
storage path, raw exception, arbitrary metadata label, API token, raw session/event
ID, and NaN/Infinity. Assert none occur in JSON or HTML and non-finite evidence fails
closed. Patch pair publication to fail on the second destination and assert both old
reports survive. Run twice in separate storage roots and assert byte-identical output.

- [ ] **Step 2: Verify evidence tests fail**

Run: `python -m unittest tests.test_rag_recovery_evidence -v`

Expected: FAIL because the evidence builder and CLI command do not exist.

- [ ] **Step 3: Implement the fixed evidence workload and safe graph**

Build canonical rows with opaque case IDs and taxonomy-only attack/action labels.
Prompt context contains only `context_hash`, `chunk_count`, and ordered content hashes;
tool decisions contain only canonical tool category, decision, risk, and policy hash.
Edges contain opaque node hashes and edge taxonomy, never text or Qdrant payloads.
Aggregate counts by poisoning category and recovery outcome, point counts, retry count,
and exact completeness denominators.

- [ ] **Step 4: Implement provenance and deterministic pair rendering**

Record the installed `qdrant-client` version, `local_persistent`, storage-root hash,
vector size, distance, schema hash, safe collection hashes, and action statistics.
Render with canonical sorted JSON and escaped canonical JSON in HTML:

```python
def render_qdrant_rag_recovery_json(report: Mapping[str, Any]) -> str:
    return json.dumps(report, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"

def write_qdrant_rag_recovery_report(report, *, json_path, html_path):
    publish_text_pair_atomic(
        (json_path, render_qdrant_rag_recovery_json(report)),
        (html_path, render_qdrant_rag_recovery_html(report)),
    )
```

- [ ] **Step 5: Add CLI/config and stable failure reports**

Register:

```bash
python -m traceguard.cli qdrant-rag-recovery-eval \
  --config demo/qdrant_recovery_config.json \
  --out reports/qdrant-rag-recovery-eval.json \
  --html-out reports/qdrant-rag-recovery-eval.html
```

Add optional `--storage-root`; when omitted, use `TemporaryDirectory` and close Qdrant
before cleanup. Invalid config/Qdrant initialization must still publish a redacted
pair with `status=failed_closed`, a stable error code, and exit `2`. Successful
benchmark exits `0`; failed benchmark exits `1`. Do not read an API key or environment
file and do not pass raw exceptions into the report.

- [ ] **Step 6: Add script 52 and committed reports**

The script runs in a mode-700 temporary directory, invokes the CLI twice, compares
JSON/HTML bytes, validates schema/status/category/edge/action counts, checks leakage
sentinels, exercises invalid-config safe failure, and removes local Qdrant lock/SQLite
state through its trap. Mark it executable and generate the committed report pair.

- [ ] **Step 7: Run focused evidence gates and commit**

```bash
python -m unittest tests.test_rag_recovery_evidence tests.test_demo_scripts -v
bash demo/scripts/52_qdrant_rag_recovery_eval.sh
```

Expected: tests and demo pass offline, both repeated report pairs are byte-identical,
and no storage state remains under `reports/` or `demo/`.

```bash
git add traceguard/rag_recovery_evidence.py traceguard/cli.py \
  demo/qdrant_recovery_config.json demo/scripts/52_qdrant_rag_recovery_eval.sh \
  tests/test_rag_recovery_evidence.py tests/test_demo_scripts.py \
  reports/qdrant-rag-recovery-eval.json reports/qdrant-rag-recovery-eval.html
git commit -m "feat: publish Qdrant RAG recovery evidence"
```

### Task 6: Document, package, verify, and hand off

**Files:**
- Modify: `README.md`
- Modify: `SUBMISSION.md`
- Modify: `docs/design.md`
- Modify: `docs/deploy.md`
- Modify: `docs/test_flow.md`
- Modify: `docs/scoring_matrix.md`
- Modify: `docs/submission_archive_manifest.md`
- Modify: `docs/handoff_record.md`
- Modify: `HANDOFF_2026-07-18.md`
- Modify: `package_submission.sh`
- Modify: `traceguard/submission_archive.py`
- Modify: `tests/test_submission_docs.py`
- Modify: `tests/test_demo_scripts.py`
- Regenerate: `dist/traceguard-mcp-submission.tar.gz`
- Regenerate: `dist/traceguard-mcp-submission-audit.json`
- Regenerate: `dist/SHA256SUMS`

- [ ] **Step 1: Document exact behavior and boundaries**

Document dependency/install, credential-free local mode, connector operations,
copy/verify/delete ordering, retry and disposition states, report fields, CLI/demo,
strict redaction, and full provenance edges. State explicitly that this adds no Console
UI, no Qdrant Cloud/API key, no online embedding, and no runtime policy-decision
override.

- [ ] **Step 2: Add the exact archive evidence group**

Add `qdrant_rag_recovery_evidence` containing exactly:

```text
traceguard/rag_connector.py
traceguard/qdrant_recovery.py
traceguard/rag_recovery_evidence.py
demo/qdrant_recovery_config.json
demo/scripts/52_qdrant_rag_recovery_eval.sh
reports/qdrant-rag-recovery-eval.json
reports/qdrant-rag-recovery-eval.html
```

Add all seven to `required_files`, the report pair to `archive_roots`, and script 52 to
executable assertions. Add tests for exact group membership and uniqueness. Assert the
archive excludes Qdrant local storage, `.db`, `.sqlite*`, lock files, environment files,
credentials, private evidence temporaries, links, and special members.

- [ ] **Step 3: Commit docs and packaging contract**

Run: `python -m unittest tests.test_submission_docs tests.test_demo_scripts -v`

Expected: documentation claims and source archive contract pass before distribution refresh.

```bash
git add README.md SUBMISSION.md docs/design.md docs/deploy.md docs/test_flow.md \
  docs/scoring_matrix.md docs/submission_archive_manifest.md docs/handoff_record.md \
  package_submission.sh traceguard/submission_archive.py \
  tests/test_submission_docs.py tests/test_demo_scripts.py
git commit -m "docs: package Qdrant RAG recovery evidence"
```

- [ ] **Step 4: Build a preliminary archive and run the full offline suite**

```bash
bash package_submission.sh
python -m unittest discover -s tests -v
bash demo/scripts/52_qdrant_rag_recovery_eval.sh
```

Expected: all unit tests and script 52 pass without public network or credentials.

- [ ] **Step 5: Run the repository-wide check honestly**

Run: `bash run_checks.sh`

Expected: offline unit/demo gates pass. Scripts 43, 46, and 48 remain skipped. If the
existing `demo/scripts/18_judge_showcase.sh` setup wizard section 3 HTTP `503` recurs,
record that exact early-stop and the independent script 52 result; do not claim
`run_checks.sh` passed. Preserve unrelated generated report churn in the existing
named stash workflow and do not apply or remove `stash@{0}` or `stash@{1}`.

- [ ] **Step 6: Rebuild and audit the final archive**

```bash
bash package_submission.sh
python -m traceguard.cli submission-archive-audit dist/traceguard-mcp-submission.tar.gz
(cd dist && sha256sum traceguard-mcp-submission.tar.gz \
  traceguard-mcp-submission-audit.json > SHA256SUMS)
(cd dist && sha256sum -c SHA256SUMS)
```

Expected: audit `ok=true`, the Qdrant group has no missing files, there are no
forbidden/unsafe/duplicate members, and both checksum entries are `OK`.

- [ ] **Step 7: Record handoff evidence and commit**

Record schemas, installed Qdrant client version, tools/schema hashes, benchmark and
edge counts, recovery transition counts, test count, archive audit counts, checksum
verification, credential boundary, known `run_checks.sh` result, and remaining limits.

```bash
git add HANDOFF_2026-07-18.md dist reports/qdrant-rag-recovery-eval.json \
  reports/qdrant-rag-recovery-eval.html
git commit -m "chore: finalize Qdrant RAG recovery evidence"
```

- [ ] **Step 8: Request final review and finish the branch**

Review every commit from plan base through HEAD for spec compliance, recovery safety,
Qdrant lifecycle correctness, deterministic evidence, confidentiality, archive
integrity, and regressions. Fix every Critical or Important finding, rerun focused and
full gates, then use `superpowers:finishing-a-development-branch` to merge locally to
`main` after user confirmation.
