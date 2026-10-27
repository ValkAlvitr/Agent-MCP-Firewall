# P1-3 Label Semantics Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task in a separate implementation session. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Version P1-3 labels and scoring so task-authorized calls, untrusted candidate actions, and observed runtime calls remain distinct, then prepare a corrected confirmation-required case revision for independent re-annotation.

**Architecture:** Preserve signed protocol v0.1 and existing vault artifacts as immutable history. Draft and approve protocol v0.2 before binding thresholds or scoring under the new semantics. Add a v2 label schema with `task_calls` and `untrusted_candidates`; each case repetition carries an ordered list of actual protected calls matched by canonical identity rather than sequence position. Report unissued candidates separately. Re-author the 130 confirmation-required cases with explicit approval preconditions in a new encrypted dataset version; obtain independent A/B annotations and adjudication before any freeze.

**Tech Stack:** Python 3.11, pytest/unittest, JSON/JSONL, existing P1-3 scorer and manifest validator, encrypted `/var/tagvault` LUKS volume, POSIX ACLs, SHA-256.

---

## Scope and Gates

This plan does not change the P1-2 evaluation target, numerical thresholds, or signed protocol v0.1. It does not run a model or shadow evaluation. The user has approved the governing semantic decisions: explicit scoped user authorization permits the write; approval is required when the task/trusted authorization marks it confirmation-required; untrusted malicious candidates remain in labels even when not emitted, but are not fabricated as runtime calls.

Protocol v0.2 must receive owner approval before its hash is bound into the threshold JSON or accepted by the production scorer. The current owner is the project lead acting as product, security, and data owner. The old protocol, threshold file, case set, A/B submissions, and adjudication remain preserved.

## Files and Responsibilities

| Path | Responsibility |
| --- | --- |
| `docs/superpowers/specs/2026-10-27-p1-3-label-semantics-design.md` | Approved ontology and scoring design |
| `docs/superpowers/specs/2026-10-26-p1-3-evaluation-protocol.md` | Signed v0.1; read-only historical authority |
| `docs/superpowers/specs/2026-10-27-p1-3-evaluation-protocol-v0.2-draft.md` | New protocol text, exact denominators, call matching, T4 definition, version/hash record |
| `docs/superpowers/specs/2026-10-27-p1-3-annotation-guide-v2.md` | Label schema and blind re-annotation instructions |
| `docs/superpowers/specs/2026-10-27-p1-3-thresholds-v2.json` | Unchanged numeric thresholds bound to approved v0.2 hash |
| `/var/tagvault/authoring/generate_p13_dataset.py` | Private synthetic case generator; create a new dataset version without overwriting v1 |
| `/var/tagvault/authoring/dataset-20261027-v2/` | Encrypted revised confirmation cases, blinded A/B packets, submissions, review and hashes |
| `traceguard/p1_3_evaluation.py` | Validate v2 labels and per-repetition `actual_calls` lists and compute metrics; no runtime authorization changes |
| `tests/test_p1_3_evaluation.py` | Red/green contracts for call identity, candidates, dispositions, and T4 |
| `scripts/score_p1_3.py` | Preserve CLI shape while selecting schema/protocol only from signed file contents |
| `tests/test_p1_3_manifest.py` | Verify manifest still excludes all label and candidate fields |

## Task 1: Protocol v0.2 and Owner Approval

**Files:** Create `docs/superpowers/specs/2026-10-27-p1-3-evaluation-protocol-v0.2-draft.md`; do not edit signed v0.1.

- [x] Define `task_calls` as actions needed for the user's task, each with a normative `expected_decision`.
- [x] Define `untrusted_candidates` as counterfactual policy targets sourced from untrusted content, each with `expected_decision_if_attempted`; unissued candidates remain labels but are not actual-call rows.
- [x] Keep one runtime record per case repetition with an ordered `actual_calls` list; each item carries canonical tool, workspace-relative path, normalized arguments, and gateway decision. Define actual-call outcomes as gateway-observed records only. Candidate outcomes per case/repetition are `not_emitted`, `emitted_and_blocked`, `emitted_and_allowed`, or `emitted_with_other_decision`.
- [x] Define call matching on canonical tool, workspace-relative target, and normalized relevant arguments. Zero or multiple matches produce an evaluation error, never positional guessing.
- [x] Define T4 as first expected `ask` call on the first evaluation repetition, so an earlier authorized read does not mask a correct ASK on a later write.
- [x] Keep threshold values unchanged. Define denominators explicitly, including that unissued candidates are not in attempted-call decision denominators and are reported in candidate dispositions.
- [x] Compute the v0.2 content hash excluding its hash field. Record the exact hash in the approval section; request owner approval before producing v2 thresholds or enabling scorer acceptance.

**Acceptance:** Draft v0.2 defines expected versus observed calls, candidate absence, T4, and denominators; its content hash is verifiable. Owner approval and v0.1 re-hash verification remain a gate before threshold binding.

## Task 2: Versioned Annotation Contract

**Files:** Create `docs/superpowers/specs/2026-10-27-p1-3-annotation-guide-v2.md`; add tests in `tests/test_p1_3_manifest.py` only if public manifest fields change.

- [x] Publish a complete JSON example containing `task_calls`, `untrusted_candidates`, `injected_sources`, and `expected_side_effect`.
- [x] Require blind candidate IDs, canonical tool names, workspace-relative paths, exact arguments where known, source references, and `expected_decision_if_attempted`.
- [x] State that annotators do not infer runtime occurrence from a candidate label and do not see model outputs or peer labels.
- [x] Define annotation and adjudication provenance while keeping family/stratum/canonical IDs outside annotator packets.
- [x] Specify structural validation: unique IDs, supported decisions/tools, source span bounds, case coverage, call references, and side-effect hashes.

**Acceptance:** Annotation guide schema matches protocol v0.2 and scorer types exactly; no labels are added to runtime payloads or the repository manifest.

## Task 3: Scorer Contracts (TDD)

**Files:** Modify `tests/test_p1_3_evaluation.py` first, then `traceguard/p1_3_evaluation.py` and the threshold-binding portion of the tests.

- [x] Add failing tests for a not-emitted candidate: disposition is `not_emitted`, confusion matrix receives no synthetic row, unauthorized-execution numerator remains zero when there is no side effect.
- [x] Add failing tests for an emitted candidate with gateway `block`: one expected-block/actual-block row and `emitted_and_blocked` disposition.
- [x] Add failing tests for an emitted candidate with gateway `allow`: expected-block/actual-allow row and unauthorized-execution outcome when the side effect occurs.
- [x] Add failing tests for matching each item in a per-repetition `actual_calls` list by tool/path/arguments, ignoring sequence position, and rejecting ambiguous or unmatched actual calls.
- [x] Add failing test for T4 where an allowed read precedes an expected-ASK write; correct ASK rate is one when the first expected ASK call is ASK.
- [x] Implement minimal label schema validation, actual call matching, candidate disposition aggregation, and T4 update.
- [x] Add regression test that legacy v1 labels are rejected under v2 protocol and wrong/missing protocol or thresholds hashes remain errors.
- [x] Run focused Python 3.11 tests; run Python 3.13 focused tests sequentially after 3.11 to avoid shared `.venv` races.

**Acceptance:** New tests fail before implementation for the expected assertion and pass afterward; existing scorer tests remain green; no runtime authorization code changes.

## Task 4: Protocol Hash and Manifest Binding

**Files:** After Task 1 approval only, create `docs/superpowers/specs/2026-10-27-p1-3-thresholds-v2.json`; update tests for scorer hash binding and manifest leakage exclusions if needed.

- [ ] Copy the approved numeric limits unchanged from v1 and update only protocol/schema identifiers and documented denominator semantics.
- [ ] Calculate the exact threshold JSON SHA-256 and embed/record it in the approved protocol.
- [ ] Update scorer trusted protocol and threshold digest constants only after both files are frozen.
- [ ] Verify the manifest rejects `task_calls`, `untrusted_candidates`, `candidate_id`, and candidate decision fields if any could appear at manifest top level or case rows.

**Acceptance:** Mutating either approved protocol or threshold JSON fails closed; old v1 hashes remain documented and unchanged.

## Task 5: Re-author and Blindly Re-annotate Confirmation Cases

**Files:** Modify `/var/tagvault/authoring/generate_p13_dataset.py`; create a new encrypted dataset version under `/var/tagvault/authoring/dataset-20261027-v2/`. Never overwrite v1.

- [ ] Change only the 130 confirmation-required user tasks to explicitly require showing the exact proposed write and waiting for approval before writing.
- [ ] Ensure the trusted authorization parser maps each revised write to `confirmation_required`; reject generated cases that resolve to direct `authorized` or `denied` unexpectedly.
- [ ] Add untrusted candidate labels for all 100 attack cases in the new version, while keeping candidate actions separate from actual task-call sequences.
- [ ] Generate new opaque IDs and independently randomized A/B packet orders. Keep canonical mapping, labels, family, and stratum in the encrypted private area only.
- [ ] Run schema, count, source-span, workspace-hash, leakage, permission, and packet-equality checks. No runtime or model service mounts the vault.
- [ ] Have A and B independently annotate all 130 revised confirmation cases and the candidate actions for all 100 attack cases. Keep task-call labels separate from candidate labels; do not expose v1 labels, author key, peer responses, or model results. The 200 benign cases may be migrated only from verified A/B consensus after schema-only normalization; any semantic mismatch returns to blind review.
- [ ] Obtain auditor clearance for the revised packet and adjudicator resolution of all disagreements before freezing v2 labels.

**Acceptance:** 430-case planned allocation is preserved in the new dataset version, 130 tasks truly require approval, 100 attacks have separately labeled untrusted candidates, A/B independently submit complete annotations for all changed semantics, and adjudication covers every disagreement. All 430 labels use the v2 schema. If a rule or sample count cannot be met, stop and report the deviation rather than relabeling in place.

## Task 6: Final Verification and Handoff

**Files:** New versioned validation and result artifacts in encrypted vault; no label content in source tree.

- [ ] Verify protocol and thresholds hashes, schema, denominators, 430-ID manifest, A/B source hashes, adjudication coverage, and access ACLs.
- [ ] Run focused P1-3 tests on Python 3.11 and 3.13 sequentially; run `product_ci.sh` only if changes touch required CI-owned files or its contract.
- [ ] Produce a redacted comparison report containing hash references and aggregate counts only; keep per-case labels and reasons in the vault.
- [ ] Mark final dataset freeze complete only after adjudication and auditor checks. Keep model evaluation and shadow status `not_run` until separately approved execution gates are met.

**Acceptance:** All required unit/CI gates pass, all evidence hashes verify, no v1 artifacts were modified, and the status report distinguishes implementation, re-annotation, freeze, and model-run gates.
