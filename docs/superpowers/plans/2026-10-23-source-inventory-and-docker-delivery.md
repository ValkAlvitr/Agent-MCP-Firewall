# Source Inventory and Docker Delivery Verification Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to execute this plan task-by-task.

**Goal:** Create a reviewable inventory of the development tree and competition source copy, and establish exactly which Docker delivery artifact is available without altering either source tree or any existing package.

**Architecture:** Save generated inventories and inspection records under a new, clearly scoped report directory. Use read-only Git, filesystem, and Docker metadata inspection; compare source copies by relative path and content digest. Do not rebuild, retag, load, export, move, or overwrite images or archives during this work package.

**Tech Stack:** Git, `rg`, POSIX shell utilities, Docker CLI, SHA-256.

---

## Context and Current Findings

- Development repository: `/home/lt/innovation/innovation`, branch `feature/defense-chain-view`, HEAD `484ad157e034ffb0c056e8a5ee39f8248112f4d0`. At planning time `git status --porcelain=v1` reports 146 changed/untracked paths. Preserve all of them.
- Competition source copy: `/home/lt/traceguard` exists. `git -C /home/lt/traceguard` reports that the path is not a Git repository, so treat it as a source snapshot and do not initialize Git there.
- Expected package paths `/home/lt/traceguard-docker` and `/home/lt/traceguard.zip` do not exist.
- A bounded search under `/home/lt` found `/home/lt/innovation/innovation/dist/traceguard-mcp-submission.tar.gz`; it is the competition source archive, not yet established as the evaluator Docker package.
- The local Docker daemon has `traceguard-evaluator:2026-10-22` with image ID/digest `sha256:6da0adfadaa8b58007b5c8f974920397491e76495349a2678154d022aa5ce724`, plus `traceguard-evaluator:dependency-base-2026-10-22`. The evaluator image metadata and relation to any delivered archive remain unverified.
- `auto-cve-demo.js` was not found in the bounded `/home/lt` search.

The facts above are time-sensitive observations. Recheck them at execution time and record the actual command outputs and timestamp.

## Files and Artifacts

**Create:** `reports/enterprise-baseline-20261023/source-artifact-inventory/README.md` - scope, timestamp, commands, findings, limitations, and artifact index.

**Create:** `reports/enterprise-baseline-20261023/source-artifact-inventory/development-files.txt` - sorted relative file paths visible in the development working tree, excluding `.git` and this inventory directory.

**Create:** `reports/enterprise-baseline-20261023/source-artifact-inventory/competition-copy-files.txt` - sorted relative file paths in `/home/lt/traceguard`, excluding `.git` if one appears later.

**Create:** `reports/enterprise-baseline-20261023/source-artifact-inventory/development-git-state.txt` - branch, HEAD, status, tracked diff summary, untracked path list, and relevant build/dependency versions. Do not include file contents, credentials, environment values, or secret-bearing config values.

**Create:** `reports/enterprise-baseline-20261023/source-artifact-inventory/source-comparison.txt` - path-only and SHA-256 comparison of same-relative-path files in the two trees, with missing and differing files clearly separated.

**Create:** `reports/enterprise-baseline-20261023/source-artifact-inventory/docker-artifacts.txt` - searched locations, found archives, Docker image tags/IDs/digests, image metadata relevant to provenance, and the conclusion about what is and is not the actual delivered package.

Do not modify `/home/lt/traceguard`, `dist/traceguard-mcp-submission.tar.gz`, Docker images, or existing reports. The new report directory must not exist before creation; if it does, use a fresh timestamped sibling and record the chosen path.

## Task 1: Freeze the Two Source Inventories

**Files:** Create the files listed above under `reports/enterprise-baseline-20261023/source-artifact-inventory/`.

- [ ] **Step 1: Recheck repository identity and existing output paths.**

Run from `/home/lt/innovation/innovation`:

```bash
git branch --show-current
git rev-parse HEAD
git status --porcelain=v1
test -d /home/lt/traceguard
test ! -e reports/enterprise-baseline-20261023/source-artifact-inventory
```

Expected: branch and HEAD are recorded; the existing worktree changes are visible; the competition copy exists; the output path is unused. If the output path exists, choose a timestamped sibling and use it consistently for every artifact.

- [ ] **Step 2: Create the report directory and record scope.**

Create the report directory only after confirming it does not exist. Record the timestamp, both absolute source paths, current branch/HEAD, and the rule that this task is read-only against source trees and Docker artifacts.

- [ ] **Step 3: Save the development file list.**

From the development repository, write a sorted path list using `rg --files --hidden -g '!.git/**'`, excluding the new inventory directory from the result. Keep paths relative to the repository root. Include tracked, untracked, and non-ignored visible files; record that ignored files are outside this manifest's scope.

- [ ] **Step 4: Save the competition-copy file list.**

From `/home/lt/traceguard`, write a sorted path list using `rg --files --hidden -g '!.git/**'`. Keep paths relative to that root. Do not initialize Git or alter files in the copy.

- [ ] **Step 5: Capture development Git state and tool versions.**

Record `git status --porcelain=v1`, `git diff --stat`, `git ls-files --others --exclude-standard`, branch, HEAD, and versions of Python, pytest, Docker, and Compose where available. Record unavailable commands as unavailable; do not install dependencies. Do not capture environment variable values.

- [ ] **Step 6: Verify inventory completeness and preservation.**

Check each manifest is sorted, contains no absolute paths, and has no duplicate lines. Re-run `git status --porcelain=v1` and confirm this task added only files under the chosen report directory; all pre-existing changed/untracked paths remain present.

## Task 2: Compare the Source Copies

**Files:** Create `source-comparison.txt`.

- [ ] **Step 1: Compare relative path sets.**

Compare the two saved lists and report paths only in development, paths only in the competition copy, and paths shared by both. Do not infer source equivalence from matching file counts.

- [ ] **Step 2: Compare shared file contents.**

For every shared relative path, compute SHA-256 in each tree and report matching and differing paths. Use null-delimited path handling so spaces and unusual names are preserved. Do not follow symlinks outside either source root; record symlink entries separately if encountered.

- [ ] **Step 3: Summarize the differences.**

Group differences by source code, tests, docs, scenarios, reports, and packaging/deployment files. The summary must link each category to the exact path list or digest evidence and must not claim that all files match unless every shared file was hashed and every unshared file was accounted for.

## Task 3: Establish Docker Delivery Provenance

**Files:** Create `docker-artifacts.txt`.

- [ ] **Step 1: Repeat bounded artifact searches.**

Search `/home/lt` for Docker archive formats and evaluator package directories, and search the two source trees for Dockerfiles, Compose files, evaluator scripts, and `auto-cve-demo.js`. Record exact search roots and depth or filename filters so a negative result has a clear scope.

- [ ] **Step 2: Capture Docker image metadata.**

Use `docker image inspect traceguard-evaluator:2026-10-22` and `docker image inspect traceguard-evaluator:dependency-base-2026-10-22` to record IDs, RepoDigests, creation time, labels, OS/architecture, entrypoint, command, working directory, exposed ports, and declared volumes. Redact environment values; record only variable names. Do not run or export the image.

- [ ] **Step 3: Inspect archive identity without extraction.**

Record the size and SHA-256 of `dist/traceguard-mcp-submission.tar.gz`; list archive member names without extracting it. Compare its contents to the competition file list only as packaging evidence. Do not overwrite or rebuild this archive.

- [ ] **Step 4: State provenance and limits.**

Classify each found item as source archive, evaluator image present in the local daemon, or verified delivered image archive/package. Only classify an item as the actual evaluator delivery package when its provenance or matching digest is evidenced. If no image archive or package is located, state that the image is locally available but the portable delivery package remains unlocated.

## Task 4: Review the Record

**Files:** Update `README.md` and the inventory artifacts only.

- [ ] **Step 1: Cross-check counts and statuses.**

Recompute line counts and status counts from the saved manifests and Git state. Make sure the report distinguishes files in a tree from Git-tracked files and from changed/untracked paths.

- [ ] **Step 2: Check for sensitive output.**

Search the new report directory for likely secret values, tokens, private keys, database contents, or environment values. Remove any accidental sensitive output from the new artifacts only; do not alter existing user files.

- [ ] **Step 3: Review scope and conclusions.**

Confirm no test suite ran, no source files changed, no Docker container started, and no image/archive was changed. Record unresolved questions for the next P0-1 decision: whether the daemon image can be tied to an external delivery copy, and how to preserve/compare any recovered package safely.

## Completion Criteria

- Both source trees have timestamped, sorted, relative-path inventories.
- The development Git state is recorded without losing or changing pre-existing work.
- Shared files have content hashes; all path-only and content differences are classified or linked to evidence.
- Docker image metadata and bounded archive search results are recorded without running or rebuilding images.
- The competition archive is not mislabeled as the evaluator Docker package.
- The report states any remaining provenance gap and the exact next evidence needed.
- No tests, model requests, commits, branch changes, or modifications to the competition copy occurred.
