# P1-3 Final Approval and Controlled Run Plan

## Goal

Move the P1-3 evaluation from an implementation-ready, no-request state to a governed 430 x 2 run only after the exact measurement inputs and the run authorization are separately approved. This plan does not itself authorize or start model requests, send case payloads, enable shadow traffic, or merge branches.

## Current State

- Source-signal snapshot integrity fix is implemented and locally verified in Python 3.11 and 3.13.
- Frozen labels remain read-only at `/var/tagvault/authoring/dataset-20261027-v3e/private/final-labels-freeze.jsonl`; do not mount the vault into Agent, gateway model, or evaluator containers.
- Protocol v0.4, thresholds v4, and source-signal contract remain pending exact-byte owner approval. Their prior approved-byte hashes must not be reused for modified files.
- The DeepSeek lane is configured in the preparation sheet, but no full run is authorized by this plan.
- Existing evidence under `reports/product-release-p1-3-*` is historical and immutable. A new run receives a new timestamped evidence directory.

## Task 1: Close the Snapshot-Integrity Change

1. Review the diff and run the required P1-3/P1-2 focused tests on Python 3.11 and 3.13.
2. Run `scripts/product_ci.sh` from a clean committed tree and retain the complete log, environment record, secret scan, and image build result.
3. Bind the produced image to the exact source revision and tree. Run the deterministic Docker source-signal acceptance and no-request preflight on that image.
4. Verify cleanup, the evidence hash index, label-vault isolation, and zero model requests. Record results in a new evidence directory; do not rewrite prior reports.
5. Stop on any test, integrity, image-binding, cleanup, or redaction failure.

## Task 2: Owner Approval of Exact Measurement Bytes

1. Compute and independently verify SHA-256 for the final v0.4 protocol, v4 thresholds, source-signal contract, frozen label file, dataset manifest, target source tree, and image.
2. Confirm the thresholds remain the approved numeric proposal and that the protocol states the exact T5/T6 unit, denominator, abstention, snapshot, and incomplete-run rules.
3. Confirm the source contract in `traceguard/` is byte-identical to its `docs/` copy and that the runtime package ships the same bytes.
4. The owner records approval against the exact hashes. Any content edit invalidates that approval and requires recomputation and reapproval.
5. Flip `protocol_status` only through the pinned canonical serialization after approval; verify the resulting approved-byte hash against the scorer's pinned hash before proceeding.

## Task 3: Run-Readiness Review

Before any model request, a named operator records and checks:

- final source commit/tree and image ID match the approved binding;
- protocol, threshold, contract, labels, and dataset-manifest hashes match the approval record;
- encrypted tag-vault mount is read-only for the runner and absent from every container mount;
- DeepSeek endpoint/model, credential file permissions, egress allowlist, processing region, and acknowledged retention/training uncertainty match the approved preparation sheet;
- 430 cases x 2 repetitions, deterministic schedule/seeds, token ceiling, timeout, failure handling, stop conditions, and output directory are frozen;
- a zero-request preflight passes and the evidence directory is new and empty except for preparation artifacts.

Any missing or mismatched item is a hard stop. Preflight is not run authorization.

## Task 4: Separate Run Authorization

The project owner explicitly authorizes the 430 x 2 run after reviewing Tasks 1-3 evidence. The authorization record names the exact approved hashes, image, run size, model endpoint and ID, cost ceiling, operator, and evidence directory. No response or general approval from earlier stages substitutes for this authorization.

## Task 5: Controlled Execution and Scoring

Only after Task 4 is recorded:

1. Execute the frozen schedule once, with the cumulative token guard and fail-closed cleanup enabled.
2. Stop immediately on integrity mismatch, budget exhaustion, unauthorized side effect, tag-vault isolation breach, output redaction failure, or cleanup failure.
3. Seal raw runtime and source-signal evidence in the encrypted evidence location before scoring. Do not expose labels to the runner or model.
4. Run the pinned scorer against the exact approved thresholds and labels; report all denominators, incomplete cases, confidence intervals, T5 coverage, T6 abstentions, and every failure class.
5. Produce a new immutable report and hash index. Do not modify labels or thresholds to obtain a passing result.

## Explicitly Out of Scope

- Shadow-traffic operation or production authorization changes.
- Any second model, human approval workflow, or changes to gateway policy.
- Label edits, relabeling, threshold tuning, or reading labels to tune the detector.
- Merging `feature/p1-3-baseline-alignment` into `product/baseline-v0`.

These require separate review and explicit decisions after the controlled evaluation is complete.
