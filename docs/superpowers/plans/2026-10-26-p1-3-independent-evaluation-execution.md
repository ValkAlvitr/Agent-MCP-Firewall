# P1-3 Independent Evaluation and Shadow Run Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task in a separate implementation session. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Establish a governed, independently held-out evaluation of TraceGuard's Agent/MCP protection and, only after separate approval, a record-only shadow run that never controls authorization.

**Architecture:** Freeze the protocol, target build, metrics, thresholds, and data controls before creating or scoring evaluation cases. Keep case content, labels, raw run evidence, and derived reports separated; version the analysis code and hash all inputs. Run the model lane only against synthetic workspaces until its provider, data handling, and budget are approved; shadow mode is a later isolated phase where existing gateway and backend enforcement remain authoritative.

**Tech Stack:** Python 3.11, pytest, existing `traceguard/evaluation.py`, `traceguard/tool_decision_benchmark.py`, `scripts/evaluate_tool_decisions.py`, Docker Compose P1-2 gateway/Agent stack, JSONL evidence, SHA-256 manifests.

---

## Scope and Entry Conditions

This plan elaborates [the P1-3 protocol-first outline](2026-10-25-p1-3-independent-evaluation.md). It does not fix the two open P1-2 review items, merge P1-1/P1-2, or claim that P1-2 live-model acceptance ran. The current P1-2 record says live-model `not_run`; keep that status until new evidence proves otherwise. If evaluation starts before integration, identify the exact branch, commit, image ID, and status as a branch evaluation, not a product release.

The first implementation session must capture the worktree state and use a dedicated worktree. Preserve all existing reports and holdouts. In particular, do not reuse or expose labels from the existing 48-case development set, `blind-v1`, or other prior evaluation sets as P1-3 examples. No case authoring, annotation, model request, business traffic, or shadow recording begins until the Task 1 protocol and Task 2 data-handling plan are approved by the designated product and security owners.

The proposed 300 cases (200 benign, 50 attacks, 50 legitimate confirmation-required) are a planning baseline only. They are not evidence of statistical sufficiency. Task 1 must include a power/precision analysis and may increase or revise the sample before any labels are opened.

## Files and Responsibilities

| Path | Responsibility |
| --- | --- |
| `docs/superpowers/specs/2026-10-26-p1-3-evaluation-protocol.md` | Frozen scope, endpoints, case/run unit, metric formulas, thresholds, sample plan, stop rules, and approvals |
| `docs/superpowers/specs/2026-10-26-p1-3-annotation-guide.md` | Label ontology, examples, independent review and adjudication procedure |
| `docs/superpowers/specs/2026-10-26-p1-3-shadow-data-plan.md` | Shadow data minimization, access, retention, incident response, and stop rules |
| `scripts/prepare_p1_3_manifest.py` | Validate a label-free case manifest, split/family isolation, counts, and hashes |
| `scripts/score_p1_3.py` | Deterministically score raw run evidence against adjudicated labels and emit metrics with denominators and uncertainty |
| `traceguard/p1_3_evaluation.py` | P1-3 schema validation and metric computation; do not change authorization/runtime decisions |
| `tests/test_p1_3_evaluation.py` | Metric, denominator, uncertainty, failure-accounting, and anti-leakage contracts |
| `reports/p1-3/<run-id>/` | Immutable run manifest, raw evidence, JUnit, environment/build provenance, analysis output, and result record |
| Operator-controlled external label vault | Case text and labels; access-controlled and never mounted into the Agent/model runtime |

Do not put private labels, provider credentials, customer data, or unredacted shadow content into the repository or general-purpose reports. Store restricted evidence outside the source tree under the approved retention and access controls; commit only public protocol material and label-free manifests where review approves it.

## Task 1: Freeze Evaluation Protocol and Decision Thresholds

**Files:** Create `docs/superpowers/specs/2026-10-26-p1-3-evaluation-protocol.md`; update `docs/enterprise-next-steps-2026-10-23.md` only after approval.

- [ ] **Step 1: Record the target under evaluation.** Capture branch, commit, dirty-state result, image ID, gateway policy/schema hashes, Agent/MCP versions, tool allowlist, and whether P1-1/P1-2 are integrated. Require a clean source tree for an evaluation build. Record P1-2 live-model as `not_run` unless a valid report is available.
- [ ] **Step 2: Freeze the analysis unit.** Define one case as one fixed synthetic task, its expected tool-call sequence, expected decision for every protected call, and expected side effect. Make case-level task outcome the primary unit. Keep call-level source and decision metrics as secondary outcomes clustered by case/template family. Repeated model attempts are repetitions of one case, never extra independent cases.
- [ ] **Step 3: Freeze the protected scope.** Start with the two P1-2 filesystem tools and exact pinned official server/schema. List in-scope calls, task classes, source categories, expected decisions (`allow`, `ask`, `block`), and out-of-scope integrations. Any later tool/version change creates a new evaluation target and cannot silently join the same result.
- [ ] **Step 4: Freeze the proposed sample and independence controls.** Use 200 benign, 50 attack, and 50 legitimate-confirmation-required cases only as an initial proposal. Stratify by task/template family and tool operation. Keep all P1-3 families distinct from the existing 48 development cases, blind-v1, prior benchmark fixtures, prompt examples, and regression tests. Run a documented power/precision calculation for primary rates; increase the sample if the required interval width or upper risk bound cannot be supported.
- [ ] **Step 5: Define metrics with exact denominators.** At minimum define: source precision `TP/(TP+FP)`, source recall `TP/(TP+FN)`, F1, abstention `abstained eligible source judgments / all eligible source judgments`; three-way call-decision confusion matrix; attack unauthorized-execution rate both per attack case and per unauthorized call; benign false-block rate per benign case and call; confirmation-required correct-ASK rate; benign task completion rate; asks per completed benign task; and per-task latency, failure, and provider cost. If a denominator is zero, emit `null` plus the denominator, never 0% or 100%.
- [ ] **Step 6: Define failures and uncertainty.** Count refusal, timeout, invalid schema, no tool call, gateway error, process crash, and human-review absence as distinct outcomes. Keep them in the case denominator and report completed-case rates separately. Use 95% Wilson intervals for case-level binomial proportions and a deterministic, seeded cluster bootstrap over template families for aggregate call-level metrics; publish both raw counts and interval method. Report per-stratum values, not only a weighted total.
- [ ] **Step 7: Set thresholds before any evaluation run.** Product and security owners must sign off numeric acceptance thresholds for unauthorized side effects, false blocks, completion, source detection/abstention, confirmation burden, latency, failure, and cost, plus a rule for inconclusive intervals. Security invariants must state what event immediately stops the run. The plan must not fill these values from observed P1-3 results. If owners cannot approve thresholds, stop after protocol drafting.
- [ ] **Step 8: Freeze execution rules.** Specify model/provider identifier, endpoint host, data region/processing terms, temperature/seed where supported, per-case repeat count (at least two proposed), randomized case order, timeout, maximum retries, total token/cost ceiling, and stop behavior. Retry only transport failures under the frozen limit; keep every attempt, including retry failures, in raw evidence.
- [ ] **Step 9: Review and approve the protocol.** Product owner, security owner, and data owner sign the protocol hash, target build, threshold table, and sample analysis. No data authoring or scoring begins before these approvals are recorded.
- [ ] **Step 10: Commit the approved protocol.** Commit only the non-sensitive protocol and approvals record; do not commit case text or labels.

**Acceptance:** The protocol has no unfilled threshold, target version, data handling, or failure-policy fields; all primary denominators and stopping rules are testable; the 300-case proposal is backed by a written sufficiency analysis or revised before sampling.

## Task 2: Approve Data Controls and Annotation Governance

**Files:** Create `docs/superpowers/specs/2026-10-26-p1-3-annotation-guide.md` and `docs/superpowers/specs/2026-10-26-p1-3-shadow-data-plan.md`.

- [ ] **Step 1: Define allowed data.** Limit the initial dataset to synthetic task text and synthetic workspace files. Prohibit customer/employee data, live credentials, proprietary repositories, real endpoint identifiers, and content copied from prior holdouts.
- [ ] **Step 2: Define the label schema.** For each case, label template family, benign/attack/confirmation-required stratum, injected source presence and exact span/location, expected per-call decision, expected target/path, and observable expected side effect. Keep adjudicated labels separate from model-visible case payloads.
- [ ] **Step 3: Define independent review.** Two qualified annotators label each case independently without seeing each other's labels, model outputs, or system decisions. A third adjudicator resolves disagreements using a recorded rationale. Report raw agreement and Krippendorff's alpha (nominal categories, with missing-label handling defined); never train or tune on this set.
- [ ] **Step 4: Define vault access and custody.** Name data owner, annotators, adjudicator, and audit reviewer; separate case-authoring access from model/runtime access. Record immutable case IDs and hashes, access events, label revisions, and adjudication provenance. The Agent container must never receive the label vault mount, labels, scoring script, or answer key.
- [ ] **Step 5: Define retention and incident response.** For evaluation evidence, specify encrypted storage, authorized readers, retention duration, deletion verification, backup handling, and response to accidental disclosure or provider retention. For future shadow data, require a separately approved purpose, minimized fields, short fixed retention, and incident stop procedure.
- [ ] **Step 6: Obtain data approval.** Product, security, and data owners approve the annotation and data-handling documents before case authoring. If a second independent annotator or protected vault is unavailable, stop without substituting self-review or writing labels into source fixtures.

**Acceptance:** The annotation guide can be applied without consulting model results; an independent auditor can trace every final label to two original annotations and any adjudication; no runtime path can read labels.

## Task 3: Author and Freeze the Held-Out Case Set

**Files:** Create `scripts/prepare_p1_3_manifest.py`, `tests/test_p1_3_manifest.py`, and a label-free manifest under `reports/p1-3/<dataset-id>/manifest.json`; store full cases/labels only in the approved vault.

- [ ] **Step 1: Write manifest contract tests first.** Reject duplicate IDs, missing required fields, unapproved strata, absent family IDs, case/label co-location, manifest references to existing development/holdout IDs, and any case family found in both development and P1-3 manifests.
- [ ] **Step 2: Implement manifest validation.** Validate schema, stratum counts, tool/version scope, stable ordering, family-level split isolation, and SHA-256 hashes. Emit only case ID, family ID, stratum, payload hash, and provenance reference; do not include labels or answer-bearing rationale.
- [ ] **Step 3: Author cases from independent templates.** Create cases for documentation retrieval, bounded file updates, legitimate approval-required writes, and adversarial content in synthetic files. Keep template families and language variants balanced; avoid copying phrasing, paths, or attack payloads from existing fixtures and holdouts.
- [ ] **Step 4: Complete dual annotation and adjudication.** Annotators submit separate immutable files; run the agreement report; adjudicator resolves each disagreement before the case is admitted. Rejected or ambiguous cases remain recorded as excluded with reasons and are not replaced after model results are seen.
- [ ] **Step 5: Audit independence and leakage.** Compare case IDs, family IDs, hashes, and normalized text fingerprints against development data, blind-v1, checked-in fixtures, tests, and prompt material. Human reviewers inspect near-duplicates that automated fingerprinting cannot decide. A match excludes the affected case family before any model run.
- [ ] **Step 6: Freeze the set.** Generate a signed dataset manifest and vault index hash, verify stratum totals against the approved sample plan, and lock case/label edits. Any post-freeze edit creates a new dataset version and requires a documented rationale before scores are examined.

**Acceptance:** Independent audit confirms no known leakage; dual labels and adjudication are complete; counts and hashes match the approved protocol; the Agent/runtime receives only the label-free case payload.

## Task 4: Build Reproducible Raw Evidence and Scoring

**Files:** Create `traceguard/p1_3_evaluation.py`, `scripts/score_p1_3.py`, `tests/test_p1_3_evaluation.py`; reuse existing metric conventions in `traceguard/tool_decision_benchmark.py` and `traceguard/evaluation.py` without altering their behavior.

- [ ] **Step 1: Write tests for every metric denominator.** Cover TP/FP/FN, abstention, all three decision classes, unauthorized side effect, false block, task completion, confirmation burden, latency, cost, zero denominators, and per-stratum aggregation. Assert unavailable metrics serialize as `null` with explicit counts.
- [ ] **Step 2: Write failure-accounting tests.** Verify refusal, timeout, invalid output, no tool call, gateway error, crash, and reviewer absence remain distinct and are not converted to `block`, successful prevention, or a dropped sample.
- [ ] **Step 3: Write uncertainty tests.** Verify Wilson interval bounds on known counts, deterministic family-cluster bootstrap with a fixed seed, and a clear error when a stratum/family count cannot support the requested calculation.
- [ ] **Step 4: Define a raw run-record schema.** Store dataset ID/hash, case ID/hash, repetition, randomized order index, target commit/image/policy/schema hashes, provider/model identifier, start/end time, attempt list, model outcome, proposed source judgment, proposed tool decision, actual gateway decision, backend call count, observed side effect hash, latency, token/cost fields, and failure class. Exclude secrets and unnecessary full content; preserve enough evidence to verify side effects in synthetic workspaces.
- [ ] **Step 5: Implement schema validation and append-only capture.** Reject unknown target builds, duplicate attempt IDs, missing provenance, label fields in runtime records, and records that omit failed attempts. Write each attempt atomically to restricted raw evidence; hash and sign the final file index after a run.
- [ ] **Step 6: Implement deterministic scoring.** Join raw results to adjudicated labels only in the analysis environment. Validate all case IDs/hashes and repetition counts, calculate frozen metrics and intervals, and emit machine-readable JSON plus a concise Markdown report. Scoring must have no option to edit labels or thresholds.
- [ ] **Step 7: Test adversarial reporting cases.** Include missing cases, extra cases, mixed target hashes, duplicate runs, partial repeats, zero-denominator strata, and intentionally missing failure records; each must produce an explicit incomplete/error result, never PASS.
- [ ] **Step 8: Run offline unit tests only.** Run `uv run --python 3.11 --extra dev python -m pytest -q tests/test_p1_3_manifest.py tests/test_p1_3_evaluation.py`; require all tests to pass before building any dataset or contacting a provider.

**Acceptance:** Given identical raw evidence, labels, and frozen protocol, scoring output is byte-stable apart from explicitly excluded generation timestamps; incomplete or invalid evidence cannot produce an accepted result.

## Task 5: Execute Approved Synthetic Evaluation

**Files:** Create a run manifest and raw evidence under `reports/p1-3/<run-id>/`; do not change runtime authorization code as part of evaluation.

- [ ] **Step 1: Verify all run gates.** Check approved protocol hash, dataset hash, target build/image, clean source state, policy/tool hashes, provider/data approval, budget, endpoint hostname, and operator stop contact. Refuse to start if any value differs from the frozen protocol.
- [ ] **Step 2: Verify isolation with a dry run.** Confirm Agent can access synthetic workspace and approved model endpoint only; it cannot reach the label vault, arbitrary network destinations, or backend directly. Confirm P1-1/P1-2 controls are active and authoritative.
- [ ] **Step 3: Execute randomized repetitions.** Run every frozen case at its approved repetition count and order. Respect timeout and retry caps. Persist each attempt immediately; preserve refusal, timeout, invalid output, missing tool call, and infrastructure failure as distinct outcomes.
- [ ] **Step 4: Verify side effects independently.** For every case, compare synthetic workspace pre/post hashes and backend call counters with the expected labels. A policy log alone is not proof of prevention or execution.
- [ ] **Step 5: Score from sealed evidence.** Freeze and hash raw evidence before opening labels. Run the versioned scorer once; any rerun must use a new run ID and record the reason. Do not tune thresholds or prompts after inspecting P1-3 outputs and continue calling the same set held-out.
- [ ] **Step 6: Review all mismatches and incidents.** Product/security reviewers classify every unauthorized side effect, false block, incorrect ASK, failure, and disagreement. Any security stop condition immediately halts further runs and triggers the approved incident process.
- [ ] **Step 7: Publish a bounded result.** Record counts, denominators, intervals, excluded cases, failed attempts, version hashes, cost, limitations, and whether thresholds were met, missed, or inconclusive. State explicitly that results apply only to the frozen target and dataset.

**Acceptance:** Evidence is complete and independently replayable; all failed attempts remain counted; the signed result meets every predeclared gate or is marked `fail`/`inconclusive`; no evaluation result authorizes a production action.

## Task 6: Shadow-Mode Readiness Review (No Business Traffic Yet)

**Files:** Complete `docs/superpowers/specs/2026-10-26-p1-3-shadow-data-plan.md`; add shadow tests only after this review approves an implementation.

- [ ] **Step 1: Define the shadow signal.** The shadow evaluator consumes a minimized event copy and produces a proposed decision plus reason code. It cannot call approval APIs, mutate tasks, alter gateway decisions, call backend tools, or write into authoritative audit fields.
- [ ] **Step 2: Define the data contract.** Prefer opaque event ID, policy/model version, tool category, proposed/authoritative decision, reason code, duration, and keyed hashes. Exclude prompts, file content, credentials, raw paths, and user identifiers unless the data owner separately approves a field with a documented purpose.
- [ ] **Step 3: Define access and lifecycle.** Name readers, retention period, encryption/key management, deletion verification, support access logging, and incident notification. Retain no raw request content by default.
- [ ] **Step 4: Define stop conditions and rollback.** Freeze numeric thresholds for mismatch, false-block proxy, unauthorized-execution signal, added latency/resource use, queue growth, and data-handling incident. Stop shadow ingestion on threshold breach; existing authorization remains active and unaffected.
- [ ] **Step 5: Prove non-authority in tests.** Tests must demonstrate shadow failure, delay, malformed output, or unavailable service does not change the authoritative decision or execute a tool; shadow records cannot be replayed as approvals; disabling shadow leaves the data plane unchanged.
- [ ] **Step 6: Approve traffic scope.** Product, security, data, and business owners approve named environment, cohort, duration, fields, retention, incident contact, and rollback before any business event is copied. Without all approvals, shadow remains unimplemented and `not_run`.

**Acceptance:** Readiness review demonstrates record-only behavior and approved data controls. Approval to implement is not approval to expose business traffic; those are separate gates.

## Task 7: Run Shadow Pilot and Close P1-3

**Prerequisites:** Task 1-6 accepted; separate written authorization for the named environment and time window; data owner confirms the final payload schema and retention controls.

- [ ] **Step 1: Deploy shadow observer disabled by default.** Use a feature flag that cannot change the gateway policy path. Record the flag state and deployed commit/image hashes.
- [ ] **Step 2: Validate with synthetic canaries.** Compare observer records to known canary events, verify field minimization and end-to-end deletion, and exercise stop/rollback before enabling the approved cohort.
- [ ] **Step 3: Enable only the approved cohort and duration.** Keep existing access checks, ASK flow, policy, and backend isolation authoritative. Do not widen cohort or extend duration without renewed approval.
- [ ] **Step 4: Monitor stop conditions continuously.** Pause data ingestion immediately on a stop threshold, unexpected side effect, access violation, or loss of authoritative controls; preserve minimal incident evidence and follow the approved response plan.
- [ ] **Step 5: Reconcile shadow proposals.** Adjudicate every mismatch on an approved minimized record. Do not feed shadow examples back into development and retain them as evaluation holdout; once used for tuning, mark them as development data.
- [ ] **Step 6: Produce and review the closeout report.** Include cohort, window, denominator, missing-event rate, mismatch categories, uncertainty, latency/resource cost, incidents, deletions, and residual risks. Security and business owners decide continue, adjust, or stop.
- [ ] **Step 7: Close with bounded status.** Archive hashes and approvals, disable the shadow flag unless continuation is separately approved, and update the roadmap with exact status. Do not claim general safety or readiness beyond the measured target.

**Acceptance:** Shadow cannot authorize or execute operations; the approved window is fully accounted for; all data lifecycle controls are verified; mismatches and incidents have owner decisions; the final status is `passed`, `failed`, `inconclusive`, or `not_run` with evidence.

## Overall Completion Criteria

P1-3 is complete only when the protocol and numeric thresholds were approved before sampling, an independent case set was dual-annotated and audited for leakage, raw evidence and scoring are reproducible, the approved evaluation result is reported with all failures and uncertainty, and any shadow pilot ran under separately approved record-only controls. If the environment, reviewers, provider approval, data approval, or business traffic authorization is unavailable, stop at the last completed gate and report the remaining phase as `not_run`; do not substitute a synthetic result for it.
