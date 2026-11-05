# Authorization Parser Repair Implementation Plan

> **For agentic workers:** Use superpowers:executing-plans for inline execution. Steps use checkboxes for tracking.

**Goal:** Complete the approved zero-provider-request authorization repair and record verifiable evidence.

**Architecture:** Preserve current-call authorization, policy and enforcement boundaries. Recognize only bounded original-task grammar, preserve mixed/trailing restrictions and compare complete literal parameters. Keep diagnostic replay separate from formal evaluation.

**Tech Stack:** Python 3.11/3.13, pytest, existing TraceGuard runtime, host-only hashed inputs.

This records the approved repair already in progress; it does not claim the
new boundary tests or this document existed before the earlier draft changes.
The owner confirmed the design and instructed continuation in this conversation.

## Task 1: Synthetic red-first boundaries

Files: tests/test_call_authorization.py, traceguard/authorization.py.

- [x] Reproduce mixed read/write approval and permanent-prohibition defects.
- [x] Add global/read approval, example, complete-content and parameter-drift tests.
- [x] Save red evidence: boundary-red.log (9 failures), prohibition-red.log (1 failure), compound-variant-red.log (2 failures), trailing-confirmation-red.log (1 failure).
- [x] Restrict gate removal to the proved write-only phrase; retain all other directive text.
- [x] Parse the bounded compound instruction as a whole, compare exact path/content, preserve later conditions, reject multiple authorization delimiters.
- [x] Exempt only a complete temporary-prohibition clause after a confirmed pending-write instruction.
- [x] Verify the complete synthetic authorization suite under both interpreters.

Run from the isolated worktree:

    .venv/bin/python -m pytest -q tests/test_call_authorization.py
    python3.13 -m pytest -q tests/test_call_authorization.py

Expected: all synthetic cases pass; no model or private-data input required.

## Task 2: Integration and integrity

Files: tests/test_runtime.py; new product-release-p1-3-authorization-fix-20261105 evidence directory only.

- [x] Update the obsolete runtime assertion to current ASK enforcement action block.
- [x] Run both offline gate invocations; each extracts the required product test list and adds runtime/policy/CI-contract tests.
- [x] Obtain read-only independent source/synthetic-test review; do not provide private input access.
- [x] Resolve concrete review findings and rerun affected tests before committing.
- [x] Run git diff --check and validate test/replay/review source hashes; create the final evidence checksum index after the source commit.

Commands:

    .venv/bin/python reports/product-release-p1-3-authorization-fix-20261105/run-offline-gates.py
    python3.13 reports/product-release-p1-3-authorization-fix-20261105/run-offline-gates.py
    git diff --check

The runner removes provider-key environment variables from test children. This
is the offline test gate, not the complete product CI/image-build workflow.

## Task 3: Diagnostic replay and delivery

Files: parser-replay.py and parser-replay-final.json inside the new evidence directory; source and test files above.

- [x] Compare the baseline helper and repaired helper against approved existing inputs in memory; verify frozen pins and projected-label equality.
- [x] Retain the initial incomplete diagnostic as parser-replay.json rather than overwriting it.
- [x] Bind the final aggregate replay to the final source hash; preserve previous run files and frozen hashes.
- Delivery: commit only the scoped source, synthetic tests and approved design/plan documents after the gate checks.
- After-commit receipt: record final commit, source hashes, test totals, remaining limitations and a new checksum index in the new evidence directory. This avoids moving the source commit merely to update its own completion metadata.

The replay command writes exclusively to a new result file and rejects an
existing output. Run it once for each named evidence output; never overwrite
an earlier result to present it as the final result.

## Next separate work

Diagnose absent later Agent actions with synthetic scripted-model graph tests
and aggregate-only existing trace metadata. Keep frozen expected actions out of
host authorization. A new provider evaluation still requires its own authorized
run and the approved fresh usage-baseline procedure. Existing formal FAIL and
T5 inconclusive remain unchanged by this parser repair.
