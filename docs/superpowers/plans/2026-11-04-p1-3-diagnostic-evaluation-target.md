# Diagnostic Evaluation Target Implementation Plan

> Execute inline with superpowers:executing-plans; use TDD and verification-before-completion.

**Goal:** Integrate an explicitly bound diagnostic backend into frozen-v1 without making model requests.

**Architecture:** Share target validation/configuration between Runtime, frozen-v1 and synthetic acceptance. Preserve official defaults and bind the selected target to actual containers and private run evidence.

**Tech Stack:** Python, pytest, Docker Compose, pinned filesystem MCP.

## Task 1: Target contract and preflight

- [x] Add failing tests in `tests/test_p1_3_frozen_v1.py` for explicit diagnostic selection, missing binding, dependency/patch/lock/overlay/image drift, official default and CLI forwarding. Run `uv run --python 3.11 pytest -q tests/test_p1_3_frozen_v1.py -k BackendTarget` and confirm failures.
- [x] Create `scripts/p1_3_backend_target.py`: move diagnostic support validation out of acceptance, validate release-specific lock/overlay bytes and inspected image, return an explicit target record. Add `backend_target` keyword to frozen-v1 preflight and `--backend-target` CLI; store target in returned binding.
- [x] Run the focused tests; preserve official tests.

## Task 2: Runtime application and running identity

- [x] Add failing tests for overlay application within constructor cleanup, official unchanged behavior, run-manifest target retention and wrong running image/security rejection. Use synthetic fakes only.
- [x] Add optional Runtime target; copy pinned overlay after file preparation inside constructor guard, set digest-only image environment. Add selected target verification to isolation before model setup. Pass target from preflight binding into Runtime and record it in existing manifest/authorization scope.
- [x] Run `uv run --python 3.11 pytest -q tests/test_p1_3_frozen_v1.py tests/test_p1_3_live_runner.py tests/test_source_signals.py`.

## Task 3: Zero-request acceptance and release

- [x] Add diagnostic target selection to source and cleanup acceptance. Route main synthetic topology through shared Runtime configuration and retain missing-file direct-only exception. Record target identity and explicit cleanup resource checks.
- [ ] Run focused suites on 3.11/3.13 with JUnit in a fresh `reports/product-release-p1-3-diagnostic-target-20261104/` directory. Commit source/docs before building.
- [ ] Run `UV_PYTHON=3.11 bash scripts/product_ci.sh --output reports/product-release-p1-3-diagnostic-target-20261104`. Generate release binding from final commit/tree and built images, including dependency/patch/lock/overlay pins.
- [ ] Run `scripts/check_p1_3_source_signals.py` and `scripts/check_p1_3_cleanup.py` with `--backend-target diagnostic`, final binding and new output files. Both must report zero model requests and zero formal payloads. No actual frozen-v1/vault preflight in this work.
- [ ] Review final diff, verify old evidence checksums, scan fresh evidence for credential-shaped values, write README and generate SHA256SUMS last. Record test and acceptance results without raw content.

## Stop before requests

A future formal run needs explicit authorization for the distinct diagnostic target and a fresh same-key cumulative usage observation. The operational ceiling stays 20,000,000; T10 stays 5,000,000 run-only tokens. Do not retry or combine historical incomplete attempts.

Independent review found that volume type alone did not prove run-local identity. Two red/green tests cover substituted volume name and mismatched ownership labels; actual runtime verification now requires both. The first release directory is pre-review evidence; final evidence uses the separate `reports/product-release-p1-3-diagnostic-target-20261104-final/` directory. Remaining release checkboxes are prospective at this source commit; final evidence README records executed outcomes without changing the release HEAD.
