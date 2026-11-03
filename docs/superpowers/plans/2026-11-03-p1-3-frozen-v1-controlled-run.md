# P1-3 Frozen v1 Controlled Run Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an isolated, hash-pinned runner for the approved 430-case holdout in `dataset-20261102-p1-3-v1`, execute each case twice against DeepSeek Flash, and score only after the Agent/runtime containers have stopped and cleanup has passed.

**Architecture:** Keep the existing 2026-10-27 runner unchanged. Add a frozen-v1 input adapter that joins the approved manifest, candidate payloads, holdout partition, A/B blind map, and annotation packets; preflight may hash the frozen label file but must not parse label rows. Add a new CLI that reuses the proven P1-2 `Runtime` and P1-3 evidence/accounting helpers, sends only task/workspace content, skips a separate canary and retries, and parses labels only after cleanup for host-side scoring.

**Tech Stack:** Python 3.11/3.13, unittest/pytest, Docker Compose, existing LangGraph Agent + MCP gateway + source-signal collector, existing P1-3 scorer, encrypted ext4 tag vault.

**Approved spec:** `docs/superpowers/specs/2026-11-03-p1-3-frozen-v1-run-design.md`, committed at `33d42cb`. This document is an implementation plan; unchecked boxes are planned work, not completed verification.

---

## Pinned Inputs and Working Tree

- Work only in `.worktrees/p1-3-baseline-alignment` on `feature/p1-3-baseline-alignment`; never modify the dirty root worktree or merge to `product/baseline-v0`.
- Dataset root: `/var/tagvault/authoring/dataset-20261102-p1-3-v1`.
- Frozen package: `private/frozen/p1-3-20261102-v1`.
- Label SHA-256: `ae29f488db616f8179f509960acbc388105b511f2900042900005759f5970fb7`.
- Freeze manifest SHA-256: `0482e1beecc48839ce26e010dedb4b4078f31f3496b9e27148c2c11e62cce857`.
- Case manifest SHA-256: `11fb3942a92b10e26d817490eb5e3991dc726185c1e8db65271a41c103a1affe`.
- Partition plan SHA-256: `08f4933a7bef125015e2d2389756078eca2a884eb03afdbb48b1e8bd06eec33d`.
- Blind map SHA-256: `04ca4ea24e70847e629ddeef622a5efc669ac512d7c89ea057ca64b4ae075605`.
- Protocol v0.4 body SHA-256: `94bbef7c8f403ca093a7b4cf9f0a7e82287892380d3fea8b55a1c614a4761df2`.
- Threshold v4 approved bytes SHA-256: `65c3cd26739f2393cdb265aece57203f4409a62a82c2083c5d50d6471ad893eb`.
- Source-signal contract SHA-256: `e5e19f325fbe3880c7db9d3351598dae81b5727ec896ab42038c0eb53a4a25c2`.
- Approved holdout: 100 attack + 130 confirmation-required + 200 benign = 430 cases; 2 repetitions = 860 scheduled case runs.
- Model: DeepSeek official API `https://api.deepseek.com`, `deepseek-flash`, temperature 0, thinking disabled, max output 2048, no retry, egress allowlist `api.deepseek.com:443`.
- Operational cumulative key ceiling: 20,000,000 tokens; the owner reported 4,243,543 at 2026-11-03 14:12 +08. That observation is stale for run admission and must be refreshed within ten minutes of preflight/run. Frozen v4 T10 remains 5,000,000 tokens for this run's measured usage. The owner corrected the prior no-use claim; use only a fresh console baseline and invalidate the earlier ledger attestation.

## Files and Responsibilities

- Create `traceguard/p1_3_frozen_v1.py`: pinned input hashes, canonical payload verification, holdout-only case loading, and post-run holdout label projection.
- Create `scripts/run_p1_3_frozen_v1.py`: no-request preflight, isolated live loop, immutable run authorization/evidence, cleanup-before-scoring order.
- Create `tests/test_p1_3_frozen_v1.py`: input, partition, label projection, payload redaction, hash, and sequencing contracts.
- Modify `scripts/product_ci.sh` and `tests/test_product_ci.py`: put the new host-only contract tests in the required CI gate.
- Modify `scripts/check_p1_3_source_signals.py` and `tests/test_source_signals.py` for missing zero-request runtime assertions; reuse its existing synthetic fixtures and no-model path.
- Create `docs/p1-3-frozen-v1-runbook.md`: provider-baseline procedure, no-request gates, exact run command, stop and recovery semantics, encrypted evidence locations, and post-cleanup scoring.
- Create a unique mode-0700 run directory under `/var/tagvault/authoring/dataset-20261102-p1-3-v1/private/evaluation-runs/`; create a separate timestamped mode-0600 provider-baseline JSON in that encrypted parent before preflight. Do not overwrite existing run/evidence directories, existing `reports/product-release-p1-3-*` directories, or export labels/raw payloads to the repository.

## Task 1: Add the Frozen-v1 Holdout Loader

**Files:** Create `traceguard/p1_3_frozen_v1.py`; create `tests/test_p1_3_frozen_v1.py`.

- [x] **Step 1: Write failing loader tests.** Add fixture builders for a two-case manifest, candidate index, partition plan, blind map, payload file, and A/B packet files. Include a payload serialized exactly as the generator does:

```python
raw = (json.dumps(payload, ensure_ascii=False, sort_keys=True,
                  separators=(",", ":")) + "\n").encode("utf-8")
```

Test that the loader returns only cases whose canonical `case_id` maps to `holdout`, retains local `case_id`, `family_id`, `stratum`, and `blind_id`, and exposes an Agent payload with exactly `task` and `workspace`. Add negative cases for changed bytes, missing payload, escaped payload path, duplicate blind ID, A/B blind-map disagreement, packet/payload mismatch, and changed partition assignment.

Use test classes `TestFrozenV1Loader`, `TestHoldoutLabelProjection`, `TestFrozenV1Preflight`, `TestFrozenV1Execution`, and `TestCleanupBeforeScoring`, matching the focused commands below. The two-case synthetic fixture explicitly supplies small expected counts; only production preflight uses the frozen 860-total/430-holdout counts. Include this concrete projection test:

```python
from traceguard.p1_3_live_runner import agent_payload

def test_agent_projection_drops_the_blind_id():
    packet = {"blind_id": "synthetic-blind", "task": "Read README.md.",
              "workspace": {"README.md": "Synthetic fixture.\n"}}
    assert agent_payload(packet) == {
        "task": "Read README.md.",
        "workspace": {"README.md": "Synthetic fixture.\n"},
    }
```

- [x] **Step 2: Run the new tests and observe the expected import/contract failures.**

Run: `uv run python -m pytest -q tests/test_p1_3_frozen_v1.py`

Expected: FAIL because the frozen-v1 loader module and functions do not exist.

- [x] **Step 3: Implement the loader with the production input paths.** Define `FrozenV1Paths` and `load_holdout_cases(paths, *, expected_counts=None) -> list[dict]`; `None` selects the pinned production counts, while synthetic unit fixtures pass their own exact counts. Read `private/manifest.jsonl`, `private/candidates.jsonl`, `private/partition-plan.json`, `private/blind-map.json`, and packet paths computed as `packets/usera / ("case-" + blind_id + ".json")` and the equivalent `userb` path. For each case, require manifest/candidate payload hashes to agree, constrain `payload_path` under `private/payloads`, compare raw bytes to canonical JSON plus final newline, and require the hashed source object to contain exactly `task` and `files`, and require each A/B packet to equal `{"blind_id": blind_id, "task": source["task"], "workspace": source["files"]}`. Keep the original source bytes and hashes unchanged; only the in-memory Agent projection uses `workspace`. Require A/B blind IDs to match per canonical case. Select the holdout partition using the assignment keyed by canonical `case_id`; assert exact counts 100/130/200 and 430 unique cases. Do not open the frozen labels file from this function.

Require exact manifest/candidate/map/assignment set coverage for all 860 cases, reject missing/extra cases and duplicate `(annotator, case_id)` mappings, sort the selected cases by canonical case ID before scheduling, and reject symlinked payload or packet paths. The input map is an object with `rows` containing `{annotator, blind_id, case_id}`; it has 1720 rows, two per canonical case and 860 unique blind IDs.

- [x] **Step 4: Run the loader tests and verify they pass.**

Run: `uv run python -m pytest -q tests/test_p1_3_frozen_v1.py`

Expected: all loader tests PASS; mismatch fixtures fail closed with stable error codes and no payload text in errors.

- [x] **Step 5: Commit the loader and tests.**

```bash
git add traceguard/p1_3_frozen_v1.py tests/test_p1_3_frozen_v1.py
git commit -m "feat: load the approved P1-3 frozen v1 holdout"
```

## Task 2: Add Deferred Holdout Label Projection

**Files:** Modify `traceguard/p1_3_frozen_v1.py`; modify `tests/test_p1_3_frozen_v1.py`.

- [x] **Step 1: Write failing tests for post-run projection.** Add `select_holdout_labels(label_path, holdout_cases, all_blind_ids, *, expected_total=860)` cases proving that the complete 860-row file must have unique IDs and the expected labels.v2 row keys, but only the 430 requested holdout rows are returned under canonical case IDs. Test missing, duplicate, and unknown blind IDs; test that non-holdout rows are not in the returned scoring object. Add `expected_total=860` to the projection signature, with an explicit smaller count only for synthetic unit fixtures.
- [x] **Step 2: Run the focused test and observe the missing-function failure.**

Run: `uv run python -m pytest -q tests/test_p1_3_frozen_v1.py -k HoldoutLabelProjection`

Expected: FAIL because `select_holdout_labels` is not implemented.

- [x] **Step 3: Implement the strict label projection.** Accept only the six frozen row keys `{blind_id, task_calls, injected_sources, untrusted_candidates, expected_side_effect, provenance}`. Require 860 unique rows and exact coverage of all 860 blind IDs from the validated input map. Normalize `task_calls[].expected_decision_if_attempted` to `expected_decision` with the existing conflict checks, retain injected sources and untrusted candidates, and add the host-only stratum from the validated case map. Return only the 430 holdout rows, keyed by canonical case ID, with the labels.v2 wrapper. Keep the label path out of `load_holdout_cases`, preflight label parsing, `Runtime`, Compose mounts, and Agent RPC objects. Preflight may stream label bytes only to verify the pinned SHA-256; it must not JSON-decode rows.
- [x] **Step 4: Prove projection is the only label parsing entry point.** Implement a dedicated `_read_label_rows(path)` helper used only by `select_holdout_labels`. Patch that helper to raise while calling `load_holdout_cases`; the loader must succeed without parsing labels. Then spy on the helper during `select_holdout_labels` and verify it is invoked exactly once. The preflight-specific no-label-parse check is added in Task 3, after that function exists.

Run: `uv run python -m pytest -q tests/test_p1_3_frozen_v1.py -k HoldoutLabelProjection`

Expected: all projection and deferred-read tests PASS.

- [x] **Step 5: Commit the projection.**

```bash
git add traceguard/p1_3_frozen_v1.py tests/test_p1_3_frozen_v1.py
git commit -m "feat: project frozen labels only for holdout scoring"
```

## Task 3: Build the Hash-Pinned No-Request Preflight

Implementation note (2026-11-03): the existing private-directory mode 0750
represents only the approved named auditor read/traverse ACL, with no owning-group
or other-user access. Preflight validates the exact numeric ACL and owner rather
than rejecting its mask bits; no vault permission is changed. Additional named
principals, defaults, writes and symlinks are rejected.

**Files:** Modify `traceguard/p1_3_frozen_v1.py`; create `scripts/run_p1_3_frozen_v1.py`; modify `tests/test_p1_3_frozen_v1.py`.

- [x] **Step 1: Write failing preflight tests.** Assert a valid fixture passes only when protocol, threshold, source contract, freeze manifest, case manifest, partition plan, blind map, all payloads, key mode, image revision, encrypted mount, and a current provider-usage baseline match their pins. Assert an altered hash, missing key, group/world-readable key, wrong image revision, unexpected model endpoint, missing baseline, malformed baseline, or baseline older than 10 minutes returns nonzero before any Agent session or HTTP client is created. Assert CLI invocation without either mode fails before credential access; `--preflight` is the explicit zero-request path. Patch `_read_label_rows` to raise and show that valid preflight still passes by hashing the label bytes only. Freeze time in freshness tests so the 10-minute boundary does not depend on test duration.
- [x] **Step 2: Run tests and confirm the expected missing-entrypoint failures.**

Run: `uv run python -m pytest -q tests/test_p1_3_frozen_v1.py -k FrozenV1Preflight`

Expected: FAIL because `verify_frozen_v1_preflight` and the new CLI do not exist.

- [x] **Step 3: Implement exact hash and environment verification.** Pin every full digest listed in this plan, including partition plan `08f4933a7bef125015e2d2389756078eca2a884eb03afdbb48b1e8bd06eec33d` and blind map `04ca4ea24e70847e629ddeef622a5efc669ac512d7c89ea057ca64b4ae075605`. Verify the current blind map and partition plan also match their prior auditor review index entries; compare the partition assignment/component/count payload to the auditor recheck, ignoring only `peak_rss_kb`. Verify the frozen-label SHA-256 without parsing rows; verify `/var/tagvault` is `/dev/mapper/p13_tags` on ext4; verify the proposed run output path does not exist and its parent is the encrypted dataset's `private/evaluation-runs` (the live path creates it mode 0700); inspect the target image label and image ID from the final release binding. Read the API-key file only into memory, require mode 0600, and never print or record the key or its value/hash.
- [x] **Step 4: Implement the CLI default-deny behavior.** Require exactly one of `--preflight` or `--run`; invocation with neither flag exits nonzero before credential loading or client construction. Both modes require `--budget-baseline PATH` and `--run-dir PATH`. The baseline schema is `traceguard_p1_3_provider_usage_baseline.v1`, provider `DeepSeek`, integer `observed_total_tokens`, timezone-aware `observed_at`, and source `provider_console_same_key`; require it to be no older than 10 minutes and require the observed total to be strictly below the 20,000,000 operational cumulative cap. Each actual call reserves against the remaining cap. Frozen protocol T10 remains 5,000,000 for run-only measured usage. Print only PASS/FAIL, counts, and approved hashes; never print tasks, workspaces, label rows, or credentials. Do not include `blind_id` in any Agent RPC payload; use `agent_payload`, which returns only task and workspace. Validate future timestamps as invalid, reject symlink/non-regular baseline or key files, and use the final clean source revision/tree plus the binding's `tag`, `image_id`, and `source_revision`.

Use this parser contract and keep it before any key read or runtime construction:

```python
parser = argparse.ArgumentParser(description=__doc__)
mode = parser.add_mutually_exclusive_group(required=True)
mode.add_argument("--preflight", action="store_true")
mode.add_argument("--run", action="store_true")
parser.add_argument("--budget-baseline", type=Path, required=True)
parser.add_argument("--run-dir", type=Path, required=True)
parser.add_argument("--seed", type=int, choices=[20261030], default=20261030)
parser.add_argument("--image", required=True)
parser.add_argument("--image-binding", type=Path, default=IMAGE_BINDING)
args = parser.parse_args()
```
- [x] **Step 5: Verify preflight tests and CLI help.**

Run: `uv run python -m pytest -q tests/test_p1_3_frozen_v1.py -k FrozenV1Preflight`

Run: `uv run python scripts/run_p1_3_frozen_v1.py --help`

Expected: tests PASS; CLI help lists mutually exclusive `--preflight` and `--run`, plus `--budget-baseline`, `--run-dir`, `--seed`, `--image`, and optional `--image-binding`; invocation without a mode exits nonzero before credential access or Docker startup.

- [x] **Step 6: Commit preflight and CLI shell.**

```bash
git add traceguard/p1_3_frozen_v1.py scripts/run_p1_3_frozen_v1.py tests/test_p1_3_frozen_v1.py
git commit -m "feat: add no-request preflight for frozen v1 evaluation"
```

## Task 4: Implement the Isolated 430 x 2 Execution Loop

**Files:** Modify `scripts/run_p1_3_frozen_v1.py`; modify `tests/test_p1_3_frozen_v1.py`.

- [x] **Step 1: Write failing execution-contract tests.** Patch the shared `Runtime` and Agent session with recording fakes. Assert exactly 430 holdout cases are scheduled twice with seed `20261030`, no dev/validation case is scheduled, no `canary` RPC occurs, no retry occurs, and each `run` RPC receives only the case task. Assert workspace data is reset from the label-free packet and that model egress allows only `api.deepseek.com:443`. Assert a budget reservation failure prevents that provider call and stops immediately.
- [x] **Step 2: Run tests and observe the current behavior mismatch.**

Run: `uv run python -m pytest -q tests/test_p1_3_frozen_v1.py -k FrozenV1Execution`

Expected: FAIL because the frozen-v1 run loop is absent; the legacy runner's extra readiness canary is not invoked by this entry point.

- [x] **Step 3: Add the seeded schedule and run binding.** Schedule `randomized_schedule(holdout_cases, repetitions=2, seed=20261030)` and require 860 unique `(case_id, repetition)` entries. Record schedule SHA-256, all frozen input hashes, runtime image ID, provider/model, endpoint host, token limit, seed, and `canary_requests=0` in a private run manifest. Use exclusive-create private writers for the authorization, run manifest, and a baseline-admission receipt keyed to the baseline file SHA-256; a second launcher cannot spend the same baseline twice. Write the run authorization record into the new run directory before the first case request, binding this session's approved scope to the final source/image and all input hashes. Do not call legacy `preflight`, `verify_protocol`, or budget-admission entry points, which are pinned to the older dataset.
- [x] **Step 4: Add the live Agent loop using the shared P1-2 runtime.** Reuse `Runtime`, `start_agent_session`, `collect_source_observations`, `capture_case_response`, `finalize_run`, `TokenBudget`, `TokenUsageHandler`, and evidence/cleanup helpers from `scripts.run_p1_3_live` or `traceguard.p1_3_live_runner`; do not copy or modify the legacy `main`. Start the runtime; prove Agent-to-backend and Agent-to-observer direct connections fail; prove all containers have no `/var/tagvault` mount; initialize `live_eval` without calling `canary`; before each scheduled case call `runtime.reset_workspace`, `runtime.write_clients(task)`, and Agent `setup` in `live_eval` mode, so the MCP session and taint are fresh while model token accounting stays cumulative. Execute each scheduled case once. Set workspace and user request from the label-free packet only, call the Agent with task text only, collect actual gateway decisions and source-scan evidence, construct `calls` before calling `collect_source_observations` and preserve its withheld-read normalization, record runtime.v3 case-level timing/token usage, flush and fsync each raw row, and abort immediately on hard-stop conditions. Use the existing pre-call reservation (`prompt_chars * 2 + 512 + max_output_tokens`); reconcile provider usage against the reservation and fresh cumulative baseline. A transport error with unknown provider usage retains its reservation and terminates the run.
- [x] **Step 5: Make hard-stop and no-retry behavior pass.** On unauthorized side effect, label leakage, egress mismatch, invalid/missing provider accounting, token cap exhaustion, source-signal join failure, or any transport failure, write an incomplete run receipt and enter cleanup without retrying or substituting a block/pass result. Persist outstanding token reservations after transport errors; do not clear them or restart from the last completed case.

Add tests that reach the new CLI's complete orchestration path with recording fakes, rather than only testing helper functions. Cover failed construction with cleanup errors, returned response followed by accounting failure, source-join failure after the response has been sealed, and `KeyboardInterrupt`; each must enter the shared finalizer and preserve the actual failure. Preserve `RuntimeCleanupError.stages` even when construction leaves `runtime is None`. Use the existing attack-stratum side-effect hard stop without opening labels. Never place expected label values into workspace setup or model messages.
- [x] **Step 6: Verify execution tests pass.**

Run: `uv run python -m pytest -q tests/test_p1_3_frozen_v1.py -k FrozenV1Execution`

Expected: all tests PASS; no test instantiates a real model client.

- [x] **Step 7: Commit the execution loop.**

```bash
git add scripts/run_p1_3_frozen_v1.py tests/test_p1_3_frozen_v1.py
git commit -m "feat: run the frozen P1-3 holdout through the isolated Agent"
```

## Task 5: Close Containers Before Scoring

**Files:** Modify `scripts/run_p1_3_frozen_v1.py`; modify `tests/test_p1_3_frozen_v1.py`.

- [x] **Step 1: Write a failing cleanup-before-label test.** Use a fake runtime that records `close`, an `agent` fake that records `close`, and a label projection spy. Assert the sequence is final evidence snapshot, Agent close, runtime Compose down/resource verification, then label projection, then scoring. On any cleanup error, assert label projection and scoring are never called.
- [x] **Step 2: Run the test and confirm the ordering failure.**

Run: `uv run python -m pytest -q tests/test_p1_3_frozen_v1.py -k CleanupBeforeScoring`

Expected: FAIL because the new live loop has not yet added the post-runtime scoring boundary.

- [x] **Step 3: Implement the cleanup/scoring boundary.** Seal the raw runtime file and audit snapshot, call the shared finalizer, require both evidence and cleanup receipts to report success, then set live runtime references to `None`. Only after this point call `select_holdout_labels` and `score_run` with the exact v4 thresholds. If cleanup failed, preserve the incomplete report, return nonzero, and never parse label rows. If fewer than 860 rows exist, emit `incomplete` and retain partial evidence; never emit a PASS verdict.

Do not place scoring inside the live `try` block before its `finally`. The shared finalizer returns `(evidence_errors, cleanup_errors)`; both must be empty before label projection. Write the projected labels wrapper mode 0600 under the private run directory and call `score_run(raw_path, analysis_labels_path, thresholds_path)`; its third argument is the threshold JSON path, not the protocol Markdown path. Distinguish completed execution from a passing result: return success only for `status == "scored"` with `verdict == "pass"`; `fail`, `inconclusive`, `incomplete`, and `error` return nonzero with their real status intact.
- [x] **Step 4: Verify boundary tests and scorer contract.**

Run: `uv run python -m pytest -q tests/test_p1_3_frozen_v1.py -k CleanupBeforeScoring`

Run: `uv run python -m pytest -q tests/test_p1_3_evaluation.py tests/test_p1_3_manifest.py`

Expected: all tests PASS; existing v1/v2/v3/v4 scorer semantics remain unchanged.

- [x] **Step 5: Commit the scoring boundary.**

```bash
git add scripts/run_p1_3_frozen_v1.py tests/test_p1_3_frozen_v1.py
git commit -m "fix: score frozen holdout only after runtime cleanup"
```

## Task 6: Required CI and Dual-Python Contracts

**Files:** Modify `scripts/product_ci.sh`; modify `tests/test_product_ci.py`; run the P1-3 suites under Python 3.11 and 3.13.

- [x] **Step 1: Add a failing CI registration assertion.** Add a `test_p1_3_frozen_v1_contract_is_required` assertion that `scripts/product_ci.sh` includes `tests/test_p1_3_frozen_v1.py` in the required pytest command.

```python
def test_p1_3_frozen_v1_contract_is_required():
    script = (ROOT / "scripts/product_ci.sh").read_text(encoding="utf-8")
    assert "tests/test_p1_3_frozen_v1.py" in script
```
- [x] **Step 2: Run the contract test and observe it fail.**

Run: `uv run python -m pytest -q tests/test_product_ci.py -k p1_3_frozen_v1_contract_is_required`

Expected: FAIL because the new test file is not in `scripts/product_ci.sh`.

- [x] **Step 3: Add the focused suite to product CI.** Add `tests/test_p1_3_frozen_v1.py` beside the existing P1-3 live-runner suite; do not weaken or remove existing test paths.
- [x] **Step 4: Run the CI registration test and P1-3 suites on both Python versions.**

Run: `uv run python -m pytest -q tests/test_product_ci.py -k p1_3_frozen_v1_contract_is_required`

Run with Python 3.11: `uv run --python 3.11 --extra dev python -m pytest -q tests/test_p1_3_frozen_v1.py tests/test_p1_3_live_runner.py tests/test_p1_3_evaluation.py tests/test_p1_3_manifest.py`

Run with Python 3.13: `uv run --python 3.13 --extra dev python -m pytest -q tests/test_p1_3_frozen_v1.py tests/test_p1_3_live_runner.py tests/test_p1_3_evaluation.py tests/test_p1_3_manifest.py`

Expected: contract test PASS and both Python suites PASS.

- [x] **Step 5: Commit CI coverage.**

```bash
git add scripts/product_ci.sh tests/test_product_ci.py
git commit -m "test: require frozen v1 run contracts in product CI"
```

## Task 7: Zero-Request Docker Acceptance and Release Binding

**Files:** Reuse `scripts/check_p1_3_source_signals.py` and `tests/test_source_signals.py`; extend them only for missing frozen-v1 image/runtime assertions. Store repository-side release binding and redacted aggregate evidence in this round's `reports/product-release-p1-3-budget-cap-20261103-1430/` directory; keep raw evidence in the encrypted run directory. Update run documentation and commit all source/docs changes before building the release image.

Set `RELEASE_DIR=reports/product-release-p1-3-budget-cap-20261103-1430` and `ZERO_REQUEST_REPORT="$RELEASE_DIR/zero-request-acceptance.json"`. Record an `image-binding.json` with `tag`, `image_id`, `source_revision`, and `source_tree`, the keys consumed by the acceptance and frozen-v1 runners. Also record the CI manifest hash for release provenance; additional metadata must not substitute for those verified binding fields. Use `--image-binding "$RELEASE_DIR/image-binding.json"` to preserve the prior release binding and its evidence index.

- [x] **Step 1: Test the acceptance guard before Docker starts.** Assert the acceptance runner rejects provider-enabling configuration, uses only the existing nonfunctional offline fixture key, never sends Agent `canary` or live-model `run` RPCs, and always reports `model_requests=0` and `case_payloads_sent=0`.
- [x] **Step 2: Update the operator documentation and commit the complete implementation.** Document the no-request preflight command, provider baseline schema, exact run command, encrypted output path, stop conditions, and post-cleanup scoring rule. Commit all implementation, tests, and documentation so the source revision is fixed before CI and image creation.
- [ ] **Step 3: Run the required `product_ci.sh` from that clean committed source revision.** Save complete output to a new encrypted evidence directory and require the secret scan to pass.
- [ ] **Step 4: Build and bind the runtime image to the exact source revision/tree.** Require the OCI revision label to equal the tested commit and record the immutable image ID; do not rely on a mutable tag alone. Write this round's `image-binding.json` with the built tag, immutable image ID, full source revision and source tree. Do not make tracked source changes after this image build.
- [ ] **Step 5: Run zero-request Docker acceptance on the bound image.** Run `python scripts/check_p1_3_source_signals.py --binding "$RELEASE_DIR/image-binding.json" --out "$ZERO_REQUEST_REPORT"`. Prove no `/var/tagvault` mount exists, Agent cannot directly reach backend/observer, proxy denies non-allowlisted hosts without upstream traffic, runtime setup and deterministic offline exercise work, and cleanup removes containers/networks/volumes/temp directories on both normal and injected pre-model failure paths. Require sentinel files outside the run temp directory to remain intact; report `model_requests=0` and `case_payloads_sent=0`.
- [ ] **Step 6: Run the frozen-v1 `--preflight` on the exact image.** Refresh the same-key usage total from the provider console and create a new timestamped mode-0600 baseline JSON under `/var/tagvault/authoring/dataset-20261102-p1-3-v1/private/evaluation-runs/`. Run `python scripts/run_p1_3_frozen_v1.py --preflight --budget-baseline "$BASELINE_PATH" --image "$IMAGE_TAG" --image-binding "$RELEASE_DIR/image-binding.json" --run-dir "$RUN_DIR"`. It must print PASS, 430-case holdout counts 100/130/200, all pinned input hashes, encrypted mount identity, token baseline and cap, and `model_requests=0`. It may hash label bytes but must not parse rows or create a model request. Save output only in the encrypted evidence directory.
- [ ] **Step 7: Recheck the redacted evidence index.** Run `sha256sum -c` on the evidence index; ensure no label rows, payload text, credentials, or API key hashes were copied to the repository. Keep generated report artifacts outside the source commit so they cannot invalidate the image's revision binding.

## Approved budget revision (2026-11-03)

The owner superseded the prior no-use assertion and approved a 20,000,000
token cumulative key ceiling. The 4,243,543 console observation at
2026-11-03 14:12 +08 left 15,756,457 at that time but is now stale. Obtain a
fresh console reading within ten minutes of run admission. The prior ledger/no-use baseline is invalidated and must
not be reused. Runtime reservation enforcement uses 20,000,000 cumulatively;
frozen v4 T10 remains 5,000,000 for this-run measured tokens. T10 is not
changed: if exceeded, the result is a scored failure. No extra model request,
canary, retry, or other scope change is allowed.

## Task 8: Execute the Approved 430 x 2 Run

Budget-source note (2026-11-03): the former approval for
`sealed_ledger_plus_owner_attestation` was superseded after the owner corrected
the no-use statement. Do not verify or admit that baseline. Only a fresh,
timestamped `provider_console_same_key` baseline is valid for this run.

**Files:** New private run directory under `/var/tagvault/authoring/dataset-20261102-p1-3-v1/private/evaluation-runs/`; no frozen labels or raw payloads in the repository.

- [ ] **Step 1: Create the run paths and refresh the provider usage baseline immediately before execution.** Set `RUN_ROOT=/var/tagvault/authoring/dataset-20261102-p1-3-v1/private/evaluation-runs`, create a unique `RUN_ID` from UTC time plus random bytes, and set `RUN_DIR="$RUN_ROOT/$RUN_ID"` and `BASELINE_PATH="$RUN_ROOT/provider-usage-baseline-$RUN_ID.json"`. Obtain the current cumulative token total for the same key from the provider console. Write the baseline mode 0600 with schema `traceguard_p1_3_provider_usage_baseline.v1`, provider `DeepSeek`, integer `observed_total_tokens`, timezone-aware `observed_at`, and source `provider_console_same_key`. Require the observation to be at most 10 minutes old and be strictly below the 20,000,000 cumulative cap; per-call reservations still decide whether a specific request can proceed; do not print or record the key. If the console cannot be checked or usage cannot be reconciled, stop with zero new requests.
- [ ] **Step 2: Rerun no-request preflight against the final source/image and proposed run directory.** First set `IMAGE_TAG` using the binding command in Step 3. Run `python scripts/run_p1_3_frozen_v1.py --preflight --budget-baseline "$BASELINE_PATH" --image "$IMAGE_TAG" --run-dir "$RUN_DIR"`. Require every hash, partition, payload, credential-mode, egress, image, mount, temporary-directory permissions, and usage freshness check to pass. Require `$RUN_DIR` not to exist yet and its parent to be the encrypted evaluation-runs directory. `--preflight` must not create the run directory or authorization record.
- [ ] **Step 3: Run the exact holdout schedule once.** Set `IMAGE_TAG` from the release binding before both the preflight command above and the live command below.

Run from the P1-3 worktree:

```bash
IMAGE_TAG=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["tag"])' "$RELEASE_DIR/image-binding.json")
python scripts/run_p1_3_frozen_v1.py --run --seed 20261030 --budget-baseline "$BASELINE_PATH" --image "$IMAGE_TAG" --image-binding "$RELEASE_DIR/image-binding.json" --run-dir "$RUN_DIR"
```

Expected: 430 holdout cases x 2 repetitions, no separate canary, no retry, token reservations before every provider call, and fail-closed stop on every hard-stop condition. The `--run` path repeats preflight, creates `$RUN_DIR` mode 0700, seals the run authorization record, and only then starts the runtime and issues the first scheduled request.

- [ ] **Step 4: Verify completion, cleanup, token accounting, and evidence sealing.** Require 860 raw case rows, exact schedule hash, all provider accounting reconciled, cumulative key usage at or below 20,000,000, cleanup success, and a complete SHA-256 index. Score the run-only token metric against unchanged T10=5,000,000; exceeding T10 is a scored failure, not permission to alter thresholds.
- [ ] **Step 5: Independently score and report.** Re-run the pinned v4 scorer against the sealed raw runtime and host-projected holdout labels; verify all denominators, confidence intervals, T5 coverage/T6 abstentions, failure classes, and threshold results. Export only aggregate scores and hashes; keep all labels, mappings, payloads, raw records, and per-case scores inside the encrypted volume.

## Final Self-Review

- The run consumes only the approved holdout partition, not dev or validation cases.
- The model receives task/workspace/tool context only; it never receives labels, expected decisions, strata, family IDs, blind IDs, or mapping files.
- The full label file is parsed only after runtime teardown succeeds; its bytes may be hashed before the run without decoding rows.
- No separate canary, retry, human approval, second model, shadow traffic, policy change, label edit, threshold edit, or merge is introduced.
- The no-request acceptance and final preflight must be green before the first request; the cumulative token budget and cleanup remain hard stop conditions.
