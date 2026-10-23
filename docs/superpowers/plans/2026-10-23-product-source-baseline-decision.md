# Product Source Baseline Decision and Traceability Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to execute this plan task-by-task.

**Goal:** Select and document the source snapshot for the first enterprise product baseline, with a traceable inclusion list and a safe path from the current workspace to reviewable version control.

**Architecture:** Treat the development repository and competition snapshot as immutable evidence during the decision phase. Reuse the completed source inventory and hashes, inspect only the exact differences and candidate product files, then present source-base and versioning options with their impact. Do not stage, commit, branch, reset, clean, copy over, or modify product source until the user selects an option.

**Tech Stack:** Git, SHA-256, existing inventory reports, Markdown decision record.

---

## Context

- The preceding inventory is in `reports/enterprise-baseline-20261023/source-artifact-inventory/` and reports 1530 shared paths, 1493 byte-identical files, and 37 content differences.
- The only differing runtime file is `traceguard/cve_visual_report.py`; it has a development-tree working change. The only differing test is `tests/test_submission_docs.py`. The remaining shared-file differences are 25 docs and 10 report/evidence files.
- The development tree has 147 pre-existing changed/untracked entries as of inventory capture. The inventory directory is an additional untracked artifact. Preserve every entry and verify current state before acting.
- `/home/lt/traceguard` is the extracted competition snapshot and has no Git metadata. Do not initialize Git there or use it as a write target.
- The evaluator image exists in the local daemon, but no portable image archive was located. Linking the evaluator machine's loaded image or archive to the local image requires evidence from that machine.
- `auto-cve-demo.js` was not found as code. Rebuilding or dropping that optional demo is a separate product/demo decision and is not required to choose the enterprise source baseline.

## Files and Artifacts

**Create:** `reports/enterprise-baseline-20261023/source-baseline-decision/README.md` - decision options, evidence reviewed, chosen source baseline, and constraints.

**Create:** `reports/enterprise-baseline-20261023/source-baseline-decision/inclusion-matrix.csv` - one row per candidate path with source location, status, category, proposed disposition, and rationale. Do not include file contents or secret values.

**Create:** `reports/enterprise-baseline-20261023/source-baseline-decision/proposed-versioning-sequence.md` - proposed branch/commit sequence after source choice, with exact path groups and verification gates. This is a proposal until approved by the user.

**Read only:** `reports/enterprise-baseline-20261023/source-artifact-inventory/README.md`, `source-comparison.txt`, `development-git-state.txt`, both file manifests, and `docker-artifacts.txt`.

Do not edit or replace the inventory, source trees, competition snapshot, existing archives, Docker images, or historical reports. If the output directory already exists, use a new timestamped sibling and record its path.

## Task 1: Revalidate the Current State

**Files:** Create `README.md` after confirming output path availability.

- [ ] **Step 1: Verify repository and baseline evidence paths.**

Run:

```bash
git branch --show-current
git rev-parse HEAD
git status --porcelain=v1
test -f reports/enterprise-baseline-20261023/source-artifact-inventory/README.md
test -f reports/enterprise-baseline-20261023/source-artifact-inventory/source-comparison.txt
test -d /home/lt/traceguard
```

Expected: record current branch, HEAD, and complete current worktree count; confirm the inventory and competition snapshot still exist. Compare the current status list with the inventory-era 147 entries plus artifacts added since then. Do not assume counts remain unchanged.

- [ ] **Step 2: Choose a fresh decision-record path.**

Use `reports/enterprise-baseline-20261023/source-baseline-decision/` only if it does not exist. Otherwise create a timestamped sibling and use that path consistently. Do not overwrite any previous decision record.

- [ ] **Step 3: Record decision scope and protections.**

In `README.md`, state that this work package evaluates the baseline and versioning proposal only. Record that no source files, Git index, branch, competition snapshot, archives, or images are modified until the user chooses a path.

## Task 2: Build the Inclusion and Exclusion Matrix

**Files:** Create `inclusion-matrix.csv`.

- [ ] **Step 1: Extract changed and untracked paths.**

Use the current `git status --porcelain=v1` and `git ls-files --others --exclude-standard` as the authoritative workspace lists. Use the inventory-era status only to explain changes over time. Do not copy the full `git diff` content into the report.

- [ ] **Step 2: Classify source and test candidates.**

For every modified or untracked path under `traceguard/`, `tests/`, `scripts/`, `demo/`, `policies/`, `deploy/`, `docker/`, and packaging/configuration roots, record one row with these CSV columns:

```text
path,source_tree,status,category,proposed_disposition,rationale
```

Use only these `proposed_disposition` values: `include`, `exclude`, `review`, `generated-data`, `sensitive-review`. Set `review` when purpose or ownership is not established. Set `sensitive-review` for key material, local credentials, databases, caches, or files whose contents must not enter a product commit. Do not print secret values.

- [ ] **Step 3: Classify documentation and evidence separately.**

Add rows for changed/untracked docs, reports, fixture/evaluation data, and demo-only material. Keep generated results and historical evidence out of source commits unless a documented product requirement needs them. For each exclusion, state whether it remains in the evidence archive or should be ignored from version control; do not delete it.

- [ ] **Step 4: Reconcile the matrix to the source comparison.**

Confirm the differing shared files and the development-only source/tooling paths are represented. Record any source file already tracked in the competition snapshot but modified only in development. Verify that each current changed/untracked path in the matrix has exactly one disposition or is explicitly grouped by a documented rule.

## Task 3: Present the Baseline Options

**Files:** Update `README.md` only.

- [ ] **Step 1: Compare the viable source-base choices.**

Document these choices and their consequences:

| Option | Starting point | Main benefit | Main cost |
|---|---|---|---|
| A. Development tree | Current development checkout and selected work | Preserves the newest implementation and enterprise work already underway | Requires careful selection from the dirty/untracked workspace before it becomes traceable |
| B. Competition snapshot | `/home/lt/traceguard` archive-derived source | Starts from a curated, delivery-oriented snapshot | Requires explicitly reapplying enterprise changes and reconciling the one runtime/test divergence |
| C. New curated baseline | A new branch or clean worktree assembled from a selected snapshot and inclusion matrix | Clear product boundary and reviewable history | More setup and a full path-by-path selection step |

Do not select on behalf of the user. Recommend one option only if the evidence in the matrix supports it, and name the evidence and tradeoff behind the recommendation.

- [ ] **Step 2: Separate baseline selection from open external decisions.**

Record that evaluator image provenance needs an image ID from the evaluator machine or the original archive plus SHA-256. Give the exact read-only command to obtain the image ID:

```bash
docker image inspect traceguard-evaluator:2026-10-22 --format '{{.Id}}'
```

Do not contact another person or machine. Record `auto-cve-demo.js` reconstruction/drop as an independent demo decision, not a prerequisite for the product source baseline.

- [ ] **Step 3: Define the approval gate.**

State that a user choice of A, B, or C is required before any branch creation, index staging, commit, source copy, or code modification. List the questions the choice must settle: authoritative source, allowed path groups, and how uncommitted changes will be split into reviewable commits.

## Task 4: Prepare a Traceable Versioning Sequence

**Files:** Create `proposed-versioning-sequence.md`.

- [ ] **Step 1: Draft the sequence without executing Git mutations.**

The proposal must contain these gates in order:

1. Preserve current evidence and record branch/HEAD/status.
2. Create the selected product branch or isolated worktree only after source choice.
3. Add only `include` paths from the approved matrix; keep `exclude`, `generated-data`, and `sensitive-review` paths unstaged.
4. Split product commits by coherent ownership: runtime/security behavior, tests, deployment/package support, and documentation. Do not mix generated reports with product code.
5. Review each staged path and staged diff; scan staged content for secrets before committing.
6. Run the agreed source-level checks only after the baseline contents are selected. Record exact commands and outcomes in a new report directory.
7. Create commits only after review, then record commit IDs, tree hash, dependency lock/build inputs, and source archive/image provenance state.

- [ ] **Step 2: Add stop conditions.**

Stop before staging if any candidate file is unclassified, contains credentials/private keys/customer data, or cannot be tied to its owner and purpose. Stop before committing if staged paths differ from the approved inclusion matrix or the agreed required checks fail.

- [ ] **Step 3: Keep test-baseline work separate.**

Point to the enterprise next-steps P0-2 test baseline as a separate work package. Do not run the full suite or model evaluations while producing this decision plan. The selected source snapshot must be fixed before its test results can serve as a product baseline.

## Task 5: Review and Close the Decision Package

**Files:** Update `README.md`, `inclusion-matrix.csv`, and `proposed-versioning-sequence.md` only.

- [ ] **Step 1: Check matrix completeness and data hygiene.**

Check the CSV header and row count, verify paths are repository-relative where possible, ensure each current changed/untracked candidate has a disposition, and scan the new decision directory for likely credentials/private-key material. Record the scan method and whether it found candidate matches without copying matched values into the report.

- [ ] **Step 2: Verify no source or Git state changed.**

Run `git status --porcelain=v1` and compare the path set before and after. Only the new decision directory may be added by this work package. Do not stage or commit.

- [ ] **Step 3: Present the decision request.**

Summarize the matrix totals, recommendation, unresolved image provenance evidence, and exact source-base decision required. The package is ready for source selection; it is not a committed product baseline.

## Completion Criteria

- Current source state is revalidated and preserved.
- Every changed/untracked candidate has a proposed disposition or is explicitly marked for review.
- Development, competition snapshot, and curated-baseline options are compared without silently choosing for the user.
- A proposed Git sequence exists, with explicit no-stage/no-commit approval and security gates.
- External image provenance and the optional CVE demo decision are recorded as separate unresolved items.
- No source code, Git index, branch, archive, image, or competition snapshot is changed; no tests or model requests are run.
