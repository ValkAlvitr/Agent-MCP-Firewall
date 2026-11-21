# Gate 6 Revocation Live Tools Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add reproducible live verification and isolated failure/rotation exercises for gate 6 without exposing the formal private key or touching production state during negative tests.

**Architecture:** Add one read-only verifier for the installed mach service and one isolated exercise harness that runs a child service against temporary signed-state files and a temporary Unix socket. Tests use generated test-only keys in temporary directories. Evidence and package seals are updated only after tools and tests pass.

**Tech Stack:** Bash, Python 3, `unittest`, existing Ed25519 state primitives, systemd, AF_UNIX.

---

## File map

- Create `reports/p1-3-s2-live-control-deployment-20261121-r1/live-deployment/verify-revocation-live.sh`: read-only production service checks and a bounded signed-state socket fetch.
- Create `reports/p1-3-s2-live-control-deployment-20261121-r1/live-deployment/exercise-revocation-live.sh`: isolated child-service tests for outage, monotonic epoch, higher-epoch state replacement, and propagation timing.
- Create `reports/p1-3-s2-live-control-deployment-20261121-r1/live-deployment/tests/test_revocation_live_tools.py`: test path safety, client behavior, service lifecycle, and machine-readable outputs using test keys only.
- Modify the deployment package `README.zh-CN.md`, `LIVE-DEPLOYMENT-HANDOFF.zh-CN.md`, `IMPLEMENTATION-MANIFEST.json`, `SOURCE-BINDINGS.json`, and recursive `SHA256SUMS` only after implementation and validation.
- Do not change existing accepted receipts or production service implementation unless tests expose a necessary defect; any such change requires a separate design and acceptance cycle.

### Task 1: Test isolated revocation exercise behavior

**Files:**
- Create: `reports/p1-3-s2-live-control-deployment-20261121-r1/live-deployment/tests/test_revocation_live_tools.py`
- Read: `reports/p1-3-s2-live-control-deployment-20261121-r1/gate-6-revocation/revocation_service.py`
- Read: `reports/p1-3-s2-live-control-deployment-20261121-r1/gate-6-revocation/revocation_state.py`

- [ ] **Step 1: Write failing tests for exercise CLI safety and outcomes**

Test that the command requires an explicit temporary root, refuses production paths, reports `source_unavailable` while the child service is stopped, rejects a lower epoch through `install_state`, accepts a higher epoch, and records elapsed seconds. Generate Ed25519 keys only inside `TemporaryDirectory`.

- [ ] **Step 2: Run tests and verify expected failure**

Run: `python3 -m unittest discover -s reports/p1-3-s2-live-control-deployment-20261121-r1/live-deployment/tests -v`

Expected: FAIL because `exercise-revocation-live.sh` does not exist yet.

### Task 2: Implement isolated live exercise harness

**Files:**
- Create: `reports/p1-3-s2-live-control-deployment-20261121-r1/live-deployment/exercise-revocation-live.sh`

- [ ] **Step 1: Implement explicit sandbox-only invocation**

Require `--sandbox-root PATH`; reject `/var/lib/s2eval-revocation`, `/run/s2eval-revocation`, symlink roots, and roots outside a caller-owned mode-0700 temporary directory. Create all child files under a newly-created private subdirectory and use only test keys created inside that run.

- [ ] **Step 2: Run the focused exercise tests**

Run: `python3 -m unittest discover -s reports/p1-3-s2-live-control-deployment-20261121-r1/live-deployment/tests -v`

Expected: exercise tests PASS; no files are created below production state/socket paths.

### Task 3: Test and implement read-only live verifier

**Files:**
- Create: `reports/p1-3-s2-live-control-deployment-20261121-r1/live-deployment/verify-revocation-live.sh`
- Modify: `reports/p1-3-s2-live-control-deployment-20261121-r1/live-deployment/tests/test_revocation_live_tools.py`

- [ ] **Step 1: Add failing tests for verifier checks**

Assert nonzero exit for inactive service, wrong service user, wrong socket mode, stale/invalid signed state, unexpected private-key argument, and success only when every read-only check passes.

- [ ] **Step 2: Run tests to verify the verifier tests fail**

Run: `python3 -m unittest discover -s reports/p1-3-s2-live-control-deployment-20261121-r1/live-deployment/tests -v`

Expected: verifier tests FAIL because `verify-revocation-live.sh` is absent.

- [ ] **Step 3: Implement production checks without mutations**

The script must issue only `systemctl show`, `stat`, `namei`, `ps`, and a bounded client socket read. It must not restart/stop services, edit files, or invoke key material. Emit JSON with each check and return nonzero if any check fails.

- [ ] **Step 4: Run tests and inspect command boundary**

Run the unittest command above and `bash -n` on both shell scripts. Expected: all tests PASS and shell syntax checks are silent.

### Task 4: Package documentation and evidence boundary

**Files:**
- Modify: `reports/p1-3-s2-live-control-deployment-20261121-r1/README.zh-CN.md`
- Modify: `reports/p1-3-s2-live-control-deployment-20261121-r1/LIVE-DEPLOYMENT-HANDOFF.zh-CN.md`

- [ ] **Step 1: Document exact invocations and evidence outputs**

Explain that Chen supplies only public key and signed state; root installs using `install-revocation-root.sh`; verifier is read-only; exercise uses temporary files and test-only keys; evidence remains `offline_or_simulated` until Yu reviews live records.

- [ ] **Step 2: Check documentation against script arguments**

Run: `rg -n "verify-revocation-live|exercise-revocation-live|private key|paid|model request"` on both docs and scripts. Expected: invocation and boundary language matches the actual CLI.

### Task 5: Full verification and reseal

**Files:**
- Modify: package `IMPLEMENTATION-MANIFEST.json`, `SOURCE-BINDINGS.json`, and `SHA256SUMS`.

- [ ] **Step 1: Run gate 6 and gate 7 offline reproductions**

Run both existing `REPRODUCE.sh` scripts plus the new focused tests. Expected: all pass; gate 7 remains no-create; no formal private key or paid resource exists.

- [ ] **Step 2: Update bindings and recursive manifest**

Add hashes for the two scripts and test file to the implementation and source bindings, then regenerate the package `SHA256SUMS` using the repository's existing recursive format.

- [ ] **Step 3: Verify seals before and after top-level reproduction**

Run `sha256sum -c SHA256SUMS`, the package `REPRODUCE.sh`, then `sha256sum -c SHA256SUMS` again. Expected: all entries pass both times and existing `LEDGER-LIVE-ACCEPTANCE.json` remains byte-identical.

- [ ] **Step 4: Leave acceptance pending for Yu**

Do not edit accepted status fields. Record new tools as implementation-ready only; formal live acceptance remains pending Chen custody material, root deployment, live measurements, and Yu's independent review.
