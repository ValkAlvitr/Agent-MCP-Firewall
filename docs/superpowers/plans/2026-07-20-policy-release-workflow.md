# Policy Release Workflow Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement an auditable draft/review/approve/publish/rollback workflow for policy files with separated local RBAC roles.

**Architecture:** Add SQLite-backed release and review entities beside the existing published `policy_versions` history. Keep runtime file reads unchanged; publish and rollback atomically write the policy file and append a published version. Expose authenticated API/Console actions over the existing server and RBAC patterns.

**Tech Stack:** Python 3.10+, SQLite, standard-library HTTP server, existing policy profile helpers, `unittest`, deterministic offline demo.

---

### Task 1: Isolate the implementation and add failing store contract tests

**Files:**
- Create: `tests/test_policy_releases.py`
- Modify: `traceguard/store.py` only after RED verification

- [ ] **Step 1: Create `.worktrees/policy-release-workflow` and verify the clean baseline.**
- [ ] **Step 2: Add failing tests for release creation, immutable config hash, status transitions, review records, and published-version linkage.**
- [ ] **Step 3: Add failing tests for invalid transitions, missing approval, same-user approval/publication, and rollback provenance.**
- [ ] **Step 4: Run `python -m unittest tests.test_policy_releases -v` and confirm failure because release tables and methods do not exist.**

### Task 2: Implement SQLite release and review persistence

**Files:**
- Modify: `traceguard/store.py`
- Modify: `traceguard/policy_profiles.py`
- Test: `tests/test_policy_releases.py`

- [ ] **Step 1: Add `policy_releases` and `policy_release_reviews` schema creation with indexes and migration-safe `create table if not exists`.**
- [ ] **Step 2: Add canonical JSON/hash helpers and store methods for create, get/list, submit review, approve/reject, publish transition, and rollback transition.**
- [ ] **Step 3: Enforce immutable release content, valid status transitions, required reviewer approval, and distinct reviewer/publisher identities in the store boundary.**
- [ ] **Step 4: Make publish/rollback write the policy file atomically and create an existing `policy_versions` entry only after successful file publication.**
- [ ] **Step 5: Run `python -m unittest tests.test_policy_releases -v` and verify all store tests pass.**

### Task 3: Extend RBAC and authenticated API routes

**Files:**
- Modify: `traceguard/auth.py`
- Modify: `traceguard/server.py`
- Modify: `tests/test_auth.py`
- Modify: `tests/test_server.py`

- [ ] **Step 1: Add route rules for release list/create, submit review, review decision, publish, and rollback.**
- [ ] **Step 2: Implement handlers that derive actor identity from the authenticated session and reject role-inappropriate or same-user transitions with 401/403/400 responses.**
- [ ] **Step 3: Add API tests for anonymous, developer, security_reviewer, and admin behavior, including redacted audit detail and unchanged policy files after rejected transitions.**
- [ ] **Step 4: Run the focused auth/server/release tests and verify all pass.**

### Task 4: Add policy release Console UI and offline demo

**Files:**
- Modify: `traceguard/server.py`
- Create: `demo/scripts/53_policy_release_workflow.sh`
- Modify: `tests/test_server.py`
- Modify: `tests/test_demo_scripts.py`

- [ ] **Step 1: Add a policy release panel showing status, revision, config hash, reviewer decision/comment, and publisher metadata.**
- [ ] **Step 2: Add role-aware controls for draft, submit, review, publish, and rollback using the existing Console request helpers.**
- [ ] **Step 3: Add an offline demo with temporary users, SQLite, and policy file proving developer draft, reviewer approval, admin publish, and rollback.**
- [ ] **Step 4: Add tests for required UI markers, demo execution, same-user rejection, and policy-file contents before/after publish.**
- [ ] **Step 5: Run `bash demo/scripts/53_policy_release_workflow.sh` and focused tests.**

### Task 5: Update current docs and archive contract

**Files:**
- Modify: `docs/policy_profiles.md`, `docs/design.md`, `docs/deploy.md`, `docs/scoring_matrix.md`, `docs/one_pager.md`
- Modify: `package_submission.sh`, `traceguard/submission_archive.py`, `docs/submission_archive_manifest.md`
- Modify: `tests/test_submission_docs.py`, `tests/test_demo_scripts.py`

- [ ] **Step 1: Document the state machine, role separation, local-only scope, and published-file boundary.**
- [ ] **Step 2: Add the release demo and implementation to the archive required group without including runtime DB state or secrets.**
- [ ] **Step 3: Run documentation and archive contract tests.**

### Task 6: Full verification and handoff

**Files:**
- Modify: `reports/*.json`, `reports/*.html`, `dist/*` through repository scripts

- [ ] **Step 1: Run `python -m unittest discover -s tests` and `bash run_checks.sh`; network demos remain skipped.**
- [ ] **Step 2: Run `bash package_submission.sh`, refresh `dist/SHA256SUMS`, run archive audit and checksum verification.**
- [ ] **Step 3: Run clean-copy archive reproducibility and `git diff --check`.**
