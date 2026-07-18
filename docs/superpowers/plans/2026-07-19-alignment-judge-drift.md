# Alignment Judge Drift Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a versioned alignment judge configuration, prompt contract hash, and deterministic local-vs-external alignment drift report while preserving existing providers and runtime decisions.

**Architecture:** Keep `traceguard.alignment` and `alignment_batch` as provider/evaluation primitives. Add a focused drift module that loads a safe config, builds an immutable contract summary/hash, invokes the existing batch builder for external and local results, and compares canonical rows plus grouped metrics. Add a CLI/demo/report pair and archive/docs entries without changing runtime policy enforcement.

**Tech Stack:** Python 3 standard library, existing alignment providers, JSON/HTML reports, `unittest`, offline local mock HTTP judge.

---

### Task 1: Define config, contract, and drift tests

**Files:**
- Create: `tests/test_alignment_drift.py`
- Modify: `tests/test_alignment_provider.py` only for shared contract assertions.

- [ ] **Step 1: Write failing config/contract tests**

Test versioned config loading, required provider/contract fields, canonical `contract_sha256`, unknown-field rejection where unsafe, missing endpoint/model behavior, and absence of token/query/raw prompt in the safe summary.

- [ ] **Step 2: Write failing drift tests**

Use a deterministic fake provider and local baseline to assert exact per-event risk/score/conflict deltas, four statuses (`clean`, `semantic_drift`, `provider_unavailable`, `contract_invalid`), and aggregate dimensions for attack surface, attacker capability, and canonical tool category.

- [ ] **Step 3: Write failure/redaction tests**

Assert invalid contracts and unavailable required providers return failed reports/nonzero semantics, HTML escapes values, repeated canonical payloads are byte-identical, and endpoint query, token, raw prompt, private path and session/event IDs never appear.

- [ ] **Step 4: Run focused tests to verify failure**

Run: `python -m unittest tests.test_alignment_drift -v`

Expected: FAIL because the drift module, config loader, CLI, and report writer do not exist.

- [ ] **Step 5: Commit red tests**

```bash
git add tests/test_alignment_drift.py tests/test_alignment_provider.py
git commit -m "test: define alignment judge drift contract"
```

### Task 2: Implement config and prompt contract

**Files:**
- Create: `traceguard/alignment_drift.py`
- Create: `demo/alignment_judge_config.json`
- Test: `tests/test_alignment_drift.py`

- [ ] **Step 1: Add strict config models**

Implement versioned config loading for local/http/openai-compatible providers, bounded timeout/failure mode validation, explicit contract fields, and safe provider provenance. Read API key/token only through existing environment variables; never serialize it.

- [ ] **Step 2: Canonicalize contract and hash**

Normalize ordered lists and scalar fields into a canonical JSON object, compute `contract_sha256`, and expose only hash/count/labels in safe evidence. Reject empty goals, invalid tool/resource boundaries, and malformed decision semantics.

- [ ] **Step 3: Build provider from config**

Reuse `alignment_provider_from_env` and existing provider classes; config selects provider/model/endpoint while preserving fallback/fail-closed behavior. Return a safe config summary with endpoint origin/path hash, model, timeout, failure mode and auth configured.

- [ ] **Step 4: Run config tests**

Run: `python -m unittest tests.test_alignment_drift tests.test_alignment_provider -v`

Expected: config/contract/provider tests pass; drift comparison tests remain red until Task 3.

- [ ] **Step 5: Commit config implementation**

```bash
git add traceguard/alignment_drift.py demo/alignment_judge_config.json tests/test_alignment_drift.py
git commit -m "feat: add versioned alignment judge config"
```

### Task 3: Implement drift comparison and report writers

**Files:**
- Modify: `traceguard/alignment_drift.py`
- Test: `tests/test_alignment_drift.py`

- [ ] **Step 1: Compare canonical batch rows**

Run local baseline and configured external provider for every scenario/tool-call. Compare score/risk/conflicts/effectiveness and emit stable scenario/tool index/canonical tool fields plus `risk_disagreement`, `score_delta`, and `conflict_delta`.

- [ ] **Step 2: Add status and aggregate logic**

Classify each row/report as `clean`, `semantic_drift`, `provider_unavailable`, or `contract_invalid`. Aggregate event count, conformance/effectiveness, disagreement/score deltas, and grouped results by attack surface, attacker capability and canonical tool category.

- [ ] **Step 3: Add safe JSON/HTML output**

Write `alignment_drift_report.v1` from one canonical payload. Escape HTML values and include only safe provenance/config summaries. Use existing atomic pair publication helpers and ensure failed writes clean temporary files.

- [ ] **Step 4: Run drift tests**

Run: `python -m unittest tests.test_alignment_drift -v`

Expected: all config, drift, aggregation, failure and redaction tests pass with repeated byte-identical output.

- [ ] **Step 5: Commit drift engine**

```bash
git add traceguard/alignment_drift.py tests/test_alignment_drift.py
git commit -m "feat: add alignment drift report engine"
```

### Task 4: Add CLI, offline mock demo, and artifacts

**Files:**
- Modify: `traceguard/cli.py`
- Create: `demo/scripts/50_alignment_drift_report.sh`
- Create: `reports/alignment-drift-report.json`
- Create: `reports/alignment-drift-report.html`
- Test: `tests/test_demo_scripts.py`

- [ ] **Step 1: Add CLI command**

Implement `alignment-drift-report --config --scenarios-dir --out --html-out`; invalid config/contract/unavailable required provider writes a safe failed report and exits nonzero. Default local mode remains deterministic.

- [ ] **Step 2: Add offline mock judge demo**

Use a temporary loopback mock judge with no public network or API key, run the configured provider against the scenario fixtures, verify drift and provider-unavailable paths, and assert report schema, safe provenance, exact grouped metrics and byte stability.

- [ ] **Step 3: Regenerate committed artifacts**

Run the demo twice and require identical SHA-256 for JSON/HTML. Ensure reports contain no token, endpoint query, raw prompt, private path, session/event ID or temporary port.

- [ ] **Step 4: Commit CLI/demo/artifacts**

```bash
git add traceguard/cli.py demo/scripts/50_alignment_drift_report.sh reports/alignment-drift-report.json reports/alignment-drift-report.html tests/test_demo_scripts.py
git commit -m "feat: publish alignment drift evaluation"
```

### Task 5: Update current docs and archive manifest

**Files:**
- Modify: `README.md`, `SUBMISSION.md`, `docs/semantic_alignment.md`, `docs/scoring_matrix.md`, `docs/deploy.md`.
- Modify: `package_submission.sh`, `traceguard/submission_archive.py`, `docs/submission_archive_manifest.md`.
- Test: `tests/test_submission_docs.py`, `tests/test_demo_scripts.py`.

- [ ] **Step 1: Document configuration and scope**

Document config path/schema, prompt contract hash, environment/API key boundaries, drift states and grouped metrics. State clearly that risky second judge/ensemble and Console UI are not in this phase.

- [ ] **Step 2: Add archive group**

Require implementation, config, script, JSON and HTML in a dedicated alignment drift evidence group; exclude secrets and runtime state.

- [ ] **Step 3: Run docs/archive tests**

Run: `python -m unittest tests.test_submission_docs tests.test_demo_scripts -v`

Expected: current claims and archive group pass without changing live/hosted evidence groups.

- [ ] **Step 4: Commit docs/archive**

```bash
git add README.md SUBMISSION.md docs/semantic_alignment.md docs/scoring_matrix.md docs/deploy.md package_submission.sh traceguard/submission_archive.py docs/submission_archive_manifest.md tests/test_submission_docs.py tests/test_demo_scripts.py
git commit -m "docs: package alignment drift evidence"
```

### Task 6: Full verification and handoff

**Files:**
- Modify: `HANDOFF_2026-07-18.md` with alignment drift facts.
- Modify: `dist/traceguard-mcp-submission.tar.gz`, `dist/traceguard-mcp-submission-audit.json`, `dist/SHA256SUMS` through scripts.

- [ ] **Step 1: Run offline verification**

Run `python -m unittest discover -s tests -v` and `bash run_checks.sh`; network scripts 43/46/48 remain skipped.

- [ ] **Step 2: Rebuild and audit archive**

Run `bash package_submission.sh`, `python -m traceguard.cli submission-archive-audit dist/traceguard-mcp-submission.tar.gz`, and `(cd dist && sha256sum -c SHA256SUMS)`. Expected: archive audit `ok=true`, no forbidden/unsafe/duplicate members, alignment drift group complete.

- [ ] **Step 3: Record handoff**

Record schema/version, contract hash, provider/drift summary, grouped counts, test/archive counts and credential boundaries without raw prompts, tokens, private paths or temporary IDs.

- [ ] **Step 4: Commit final artifacts**

```bash
git add HANDOFF_2026-07-18.md dist reports
git commit -m "chore: finalize alignment drift evidence"
```

