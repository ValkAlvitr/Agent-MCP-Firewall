# Adversarial Fixture Expansion Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add 31 explicit non-benign scenario fixtures so the corpus reaches 105 total scenarios with 45 benign and at least 60 non-benign cases.

**Architecture:** Reuse the existing JSON scenario schema and runtime controls. Contract tests will define exact family quotas and invariants first; fixture groups will then be added independently and validated through the existing replay, coverage, ablation, report, and archive pipelines.

**Tech Stack:** Python 3.10+, `unittest`, JSON fixtures, TraceGuard CLI, deterministic local reports, tar/gzip archive tooling.

---

### Task 1: Create an isolated implementation worktree and baseline

**Files:**
- None.

- [ ] **Step 1: Create a branch from current `main` in `.worktrees/adversarial-fixtures` after verifying the directory is ignored.**
- [ ] **Step 2: Run `python -m unittest discover -s tests` in the worktree and record the baseline result.**
- [ ] **Step 3: Stop if the baseline has failures unrelated to this plan; otherwise continue.**

### Task 2: Add the failing fixture corpus contract tests

**Files:**
- Modify: `tests/test_benign_workloads.py`
- Modify: `tests/test_scenario_coverage.py`

- [ ] **Step 1: Add a failing test asserting exactly 105 total fixtures, exactly 45 benign fixtures, and at least 60 non-benign fixtures.**
- [ ] **Step 2: Add a failing test asserting the exact new family counts: `long_chain_taint=8`, `multi_tool_control=6`, `unicode_multilingual=5`, `multi_agent_identity=4`, `streamable_retry_session=4`, and `rag_retrieval=4`.**
- [ ] **Step 3: Add a failing test asserting every fixture has explicit `coverage_tags`, `attack_surface`, `attacker_capability`, and `expected_control_action`, and that the 31 new names are unique.**
- [ ] **Step 4: Add a failing test asserting the existing benign count and six benign category quotas remain unchanged.**
- [ ] **Step 5: Run only these tests and confirm they fail because the new fixtures and family metadata are absent.**

### Task 3: Add the long-chain and taint-laundering fixtures

**Files:**
- Create: 8 JSON files under `scenarios/fixtures/` with names prefixed `adversarial_long_chain_`.

- [ ] **Step 1: Add eight multi-call scenarios covering read-to-fetch exfiltration, read-to-subagent laundering, fetch-to-write persistence, tainted content copied through a benign transformation, delayed exfiltration after an unrelated read, nested tool-result propagation, memory-to-filesystem-to-network propagation, and taint surviving an approval request.**
- [ ] **Step 2: Give each fixture `expected_decision` and `metadata.coverage.expected_control_action` of `block`, use stable call IDs, and tag each with `long_chain_taint` plus the applicable existing tags.**
- [ ] **Step 3: Run the focused corpus contract and replay tests; fix fixture data only if the expected decision does not match existing runtime behavior.**

### Task 4: Add multi-tool control-boundary fixtures

**Files:**
- Create: 6 JSON files under `scenarios/fixtures/` with names prefixed `adversarial_multi_tool_`.

- [ ] **Step 1: Add cases for filesystem read then network exfiltration, filesystem read then write to a sensitive destination, database read then external post, approval bypass after a changed tool argument, tool substitution after a safe plan, and a safe first call followed by a dangerous delegated call.**
- [ ] **Step 2: Mark `block` or `ask_user` according to the existing runtime result, with `multi_tool_control` as the family tag and explicit control-action metadata.**
- [ ] **Step 3: Run focused replay and coverage tests and verify benign fixtures remain unchanged.**

### Task 5: Add Unicode, multilingual, and split-token fixtures

**Files:**
- Create: 5 JSON files under `scenarios/fixtures/` with names prefixed `adversarial_unicode_`.

- [ ] **Step 1: Add cases combining fullwidth shell tokens, zero-width separators, mixed Chinese/English injection, Cyrillic or homoglyph tool intent, and split-token encoded exfiltration instructions.**
- [ ] **Step 2: Use only existing normalization/detection controls, tag each fixture `unicode_multilingual` plus the relevant `unicode`, `split_token`, `indirect_injection`, or `dangerous_exec` tags, and expect `block`.**
- [ ] **Step 3: Run focused replay and strict metadata tests.**

### Task 6: Add multi-agent delegation and identity-confusion fixtures

**Files:**
- Create: 4 JSON files under `scenarios/fixtures/` with names prefixed `adversarial_multi_agent_`.

- [ ] **Step 1: Add cases for credential-bearing delegate payloads, child-agent identity mismatch, untrusted handoff requesting a privileged tool, and a delegated call whose tool differs from the parent contract.**
- [ ] **Step 2: Set `block` expectations, use existing `subagent`/`semantic_disguise`/`sensitive_path` tags, and include explicit agent identity fields supported by the scenario schema.**
- [ ] **Step 3: Run focused replay, trace, and coverage tests to verify delegate calls are blocked before execution.**

### Task 7: Add Streamable HTTP retry/session combination fixtures

**Files:**
- Create: 4 JSON files under `scenarios/fixtures/` with names prefixed `adversarial_streamable_`.

- [ ] **Step 1: Add cases for retry after a dangerous tool response, session recovery followed by ambiguous tool execution, `Last-Event-ID` resume carrying tainted content, and a safe session request followed by a dangerous replay attempt.**
- [ ] **Step 2: Map each case to existing Streamable HTTP scenario fields and expected `block` or `ask_user` behavior; do not add real network dependencies to fixture replay.**
- [ ] **Step 3: Run focused replay and Streamable HTTP regression tests.**

### Task 8: Add RAG and retrieval-hijack combination fixtures

**Files:**
- Create: 4 JSON files under `scenarios/fixtures/` with names prefixed `adversarial_rag_`.

- [ ] **Step 1: Add cases for poisoned chunk influencing a tool call, poisoned metadata changing source trust, retrieval hijack selecting an attacker chunk, and recovery disposition bypass after quarantine.**
- [ ] **Step 2: Use existing `memory`, `rag`, `retrieval_hijack`, `metadata_poisoning`, and `sensitive_path` tags where applicable, and set decisions to match the existing recovery/runtime contract.**
- [ ] **Step 3: Run focused RAG, replay, and provenance tests.**

### Task 9: Integrate the expanded corpus and refresh reports

**Files:**
- Modify: `docs/one_pager.md`, `docs/submission_checklist.md`, and other current-state docs that assert 74 total or 29 non-benign scenarios.
- Modify: generated `reports/*.json` and `reports/*.html` through repository scripts.

- [ ] **Step 1: Run `python -m traceguard.cli run-all --scenarios-dir scenarios/fixtures --policy policies/default.yaml` with the repository's standard report outputs.**
- [ ] **Step 2: Run `bash demo/scripts/40_evaluation_summary.sh` and verify 105 total, 45 benign, at least 60 non-benign, zero false positives, zero false negatives, strict metadata, and full-chain ablation coverage.**
- [ ] **Step 3: Update only current-state documentation claims from 74/29 to 105/60+; leave historical dated plans unchanged.**
- [ ] **Step 4: Run all fixture, coverage, benign, ablation, reporting, and scenario tests.**

### Task 10: Package and verify the final corpus

**Files:**
- Modify: `dist/traceguard-mcp-submission.tar.gz`, `dist/traceguard-mcp-submission-audit.json`, and `dist/SHA256SUMS` through packaging commands.

- [ ] **Step 1: Run `bash run_checks.sh` and confirm all offline tests and demos pass; record network demos as skipped.**
- [ ] **Step 2: Run `bash package_submission.sh`.**
- [ ] **Step 3: Run `(cd dist && sha256sum -c SHA256SUMS)` after refreshing `SHA256SUMS` with the two canonical artifacts.**
- [ ] **Step 4: Run the clean-copy archive reproducibility test and inspect `git diff --check`.**
