# Product Build, Release, and Deployment Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Provide a reproducible local release gate that installs locked dependencies, runs required core checks, builds and identifies the product image, and documents safe Compose deployment and rollback.

**Architecture:** `uv.lock` is the exact Python resolution used by both the runtime image and the release script. A provider-neutral `scripts/product_ci.sh` runs core regression, build-context secret checks, the image build, metadata capture, and a CLI smoke test; optional PostgreSQL/Qdrant integration remains a separate explicitly configured lane. Root Compose stays the product stack and is checked for safe defaults; manual demo tools remain outside that default. No registry push or provider-specific workflow is added until a Git remote/CI provider is configured.

**Tech Stack:** Python 3.11 slim image pinned by the locally verified amd64 digest, uv, Docker BuildKit/Compose, pytest, Bash.

---

## File Map

- Modify `pyproject.toml`: declare the existing setuptools package backend and add `pytest` and `PyYAML` as `dev` optional dependencies; keep product dependency ranges unchanged.
- Create `uv.lock`: exact cross-platform dependency resolution consumed with `--frozen`.
- Create `tests/test_project_release_metadata.py`: verify the development extra explicitly provides the tools required by the build and structural configuration tests.
- Modify `.dockerignore`: allow the committed lock file through the runtime image build-context allowlist.
- Modify `Dockerfile`: pin the base image digest, install from the lock, add OCI source/policy/lock metadata, preserve the non-root entrypoint.
- Create `scripts/product_release.py`: build the local product image, inspect its immutable image ID, and write a secret-free JSON provenance manifest.
- Create `scripts/product_ci.sh`: stable required local/CI command running required tests, build-context secret checks, image build, and CLI smoke; optional services are opt-in and explicitly reported.
- Create `tests/test_product_release.py`: fake-Docker unit tests for manifest fields, digest validation, command failure, and secret exclusion.
- Create `tests/test_runtime_context.py`: verify the build-context scanner rejects secret material without printing secret values.
- Modify `tests/test_compose_product.py`: parse Compose YAML and assert product defaults do not start attack/CVE/model automation or embed credentials; keep existing checks.
- Create `deploy/product-deployment-zh.md`: Chinese install, start, health, logs, stop, backup, upgrade, rollback, and diagnostics runbook.
- Modify `README.md`: link to product deployment instructions and state the local release command.

## Task 1: Lock Runtime Dependencies

**Files:** `pyproject.toml`, `uv.lock`

- [ ] **Step 1: Write the development-extra test**

Create a unittest that loads `pyproject.toml` with `tomllib`, asserts the build backend is `setuptools.build_meta`, asserts `project.scripts.traceguard` is `traceguard.cli:main`, and asserts `project.optional-dependencies.dev` contains `pytest>=8.4,<9` and `PyYAML>=6,<7`.

- [ ] **Step 2: Run the metadata test and confirm it fails**

Run `pytest -q tests/test_project_release_metadata.py`; expected: FAIL because the `dev` extra is absent.

- [ ] **Step 3: Add development dependencies**

Add `[build-system]` with `requires = ["setuptools>=68"]` and `build-backend = "setuptools.build_meta"`. Add `dev = ["pytest>=8.4,<9", "PyYAML>=6,<7"]` under `[project.optional-dependencies]`; do not move runtime dependencies or change their ranges.

- [ ] **Step 4: Generate and validate the lock**

Run:

```bash
uv lock
uv lock --check
uv sync --frozen --extra dev
```

Expected: all three commands exit 0 and `uv.lock` contains resolutions for the project and test extra.

- [ ] **Step 5: Verify the lock is stable**

Run `pytest -q tests/test_project_release_metadata.py`, `uv lock --check` again, and `git diff --check`. Expected: metadata test passes and no lockfile changes from the second check.

## Task 2: Pin and Label the Runtime Image

**Files:** `Dockerfile`, `.dockerignore`, `tests/test_compose_product.py`

- [ ] **Step 1: Add image-definition regression assertions**

Add a test that asserts the `FROM` line includes `python:3.11-slim@sha256:db3ff2e1800a8581e2c48a27c3995339d47bdf046da21c7627accd3d51053a93`, the Dockerfile copies `uv.lock`, `.dockerignore` explicitly allows `uv.lock`, installation uses `uv sync --frozen --no-dev`, and the image sets a non-root user and OCI source/revision labels.

- [ ] **Step 2: Run the focused test and confirm it fails**

Run `pytest -q tests/test_compose_product.py -k image_definition`; expected: FAIL against the floating-tag, pip-installed image.

- [ ] **Step 3: Update the Dockerfile**

Use the pinned base digest, install uv in the build stage, allow `uv.lock` through `.dockerignore`, copy `pyproject.toml`, `uv.lock`, `README.md`, `traceguard/`, and `policies/`, then run `uv sync --frozen --no-dev`. Set `PATH=/app/.venv/bin:$PATH`. Add build args `TRACEGUARD_SOURCE_REVISION`, `TRACEGUARD_SOURCE_TREE`, and `TRACEGUARD_POLICY_SHA256`, and OCI labels for source URL, revision, source tree, lock SHA-256, policy SHA-256, and Python base digest. Preserve UID 10001 and `ENTRYPOINT ["traceguard"]`.

- [ ] **Step 4: Run image-definition tests**

Run `pytest -q tests/test_compose_product.py`; expected: all tests pass.

## Task 3: Add Local Release Provenance Command

**Files:** `scripts/product_release.py`, `tests/test_product_release.py`

- [ ] **Step 1: Test manifest construction with a fake Docker executable**

Create a temporary executable named `docker` that returns `sha256:` plus 64 lowercase hexadecimal digits for `image inspect`, records its arguments, and returns zero for `buildx build`. Test the resulting manifest includes schema `traceguard.release.v1`, Git commit, Git tree, platform, application version from `pyproject.toml`, content-addressed policy version, Dockerfile base digest, `uv.lock` SHA-256, `policies/default.yaml` SHA-256, tag, image ID, and UTC creation time; assert it contains no environment values or secret-file content.

- [ ] **Step 2: Run the focused release tests and confirm they fail**

Run `pytest -q tests/test_product_release.py`; expected: FAIL because the CLI module does not exist.

- [ ] **Step 3: Implement the release CLI**

Implement `product_release.py build --tag TAG --output DIR`. Read `git rev-parse HEAD` and `git rev-parse HEAD^{tree}`, then create a temporary build context with `git archive HEAD .dockerignore Dockerfile pyproject.toml uv.lock README.md traceguard policies` so the image contents are exactly the committed allowlisted inputs even when the checkout is dirty. Extract with `tarfile.extractall(filter="data")`. Read the application version from the archived `pyproject.toml`; compute SHA-256 for `uv.lock` and `policies/default.yaml` from that extracted context. Since the default policy has no semantic release number, identify its immutable version as `content-sha256:<policy SHA-256>` and keep the digest in the separate `policy_sha256` field. Pass provenance build args to `docker buildx build --load --tag TAG`, then call `docker image inspect TAG --format {{.Id}}`. Reject nonzero commands and image IDs that do not match `sha256:[0-9a-f]{64}`. Write `release-manifest.json` atomically under `DIR`; never serialize environment variables, Compose interpolation, credentials, or file contents.

- [ ] **Step 4: Re-run release unit tests**

Run `pytest -q tests/test_product_release.py`; expected: all tests pass, including injected build and inspect failures.

## Task 4: Build the Required Product CI Entry

**Files:** `scripts/product_ci.sh`, `scripts/check_runtime_context.py`, `tests/test_product_ci.py`, `tests/test_runtime_context.py`

- [ ] **Step 1: Add failing gate-status tests**

Test that source changes exit 2 before any release command, while an existing untracked `reports/product-release-*/` evidence directory is allowed. On clean source state, test that the script invokes `uv lock --check`, the eight P0-2 required regression files, the context scanner, `product_release.py build`, and `docker run --rm TAG --help` in order. Test that a failed required command exits nonzero immediately. Test that absent integration endpoints print `optional_integration=not_run`, never `passed`. Add scanner tests for a PEM header, provider token prefix, literal `client_secret`, and safe `${TOKEN_ENV}`/`os.environ.get` references; assert findings show only path and rule ID.

- [ ] **Step 2: Verify the gate tests fail before implementation**

Run `pytest -q tests/test_product_ci.py`; expected: FAIL because the entry script and scanner do not exist.

- [ ] **Step 3: Implement the image-context scanner**

Use `git ls-files -z -- Dockerfile pyproject.toml uv.lock README.md traceguard policies` to identify the tracked build inputs. Reject PEM private-key headers, known provider credential prefixes, and assignments whose key is one of `api_key`, `access_token`, or `client_secret` and whose value is not an environment lookup, secret-file path, or explicit placeholder. Do not flag ordinary domain fields named `password`. Print only file path and rule ID, never the matched line. Exit 1 on any match.

- [ ] **Step 4: Implement the required shell entry**

Use `set -euo pipefail`; parse `--output DIR` and optional `--with-integration`; require `git status --porcelain=v1` to contain no source changes, while permitting only collapsed untracked `reports/product-release-*/` evidence directories so repeat runs do not invalidate themselves. This keeps tested source matched to the commit used by release provenance. Run `uv lock --check`, `uv sync --frozen --extra dev`, the eight required pytest paths from `docs/enterprise-next-steps-2026-10-23.md`, the scanner, and the release build. Run the image with `docker run --rm "$TAG" --help`. Without `--with-integration`, print `optional_integration=not_run`. With the flag, require both `TRACEGUARD_TEST_POSTGRES_DSN` and `TRACEGUARD_QDRANT_URL`, then run the `AuditPoolIntegrationTests`, `PostgresBatchIntegrationTests`, `PostgresStoreIntegrationTests`, `PostgresStoreContractTests`, and `RemoteQdrantContractTests` classes; if either variable is missing, exit 2 before printing any DSN or URL. The runbook documents the same opt-in behavior.

- [ ] **Step 5: Verify the gate unit tests**

Run `pytest -q tests/test_product_ci.py tests/test_product_release.py`; expected: all tests pass.

Example CLI behavior covered by the tests:

```bash
bash scripts/product_ci.sh --output "$RUN_DIR"
bash scripts/product_ci.sh --with-integration --output "$RUN_DIR"
```

The first invocation prints `optional_integration=not_run`; the second prints `optional_integration=passed` only after all configured database/service tests return zero.

## Task 5: Lock Product Compose Defaults

**Files:** `tests/test_compose_product.py`, `docker-compose.yml`

- [ ] **Step 1: Add structural Compose tests**

Parse `docker-compose.yml` with the `yaml.safe_load` development dependency and test that Qdrant is profile-gated, each product service has no demo/attack/CVE/model command, image secrets are file-backed, gateway/control-plane/worker services retain their current network and read-only boundaries, and all six application services use one required `TRACEGUARD_IMAGE_TAG`.

- [ ] **Step 2: Run structural tests against the current stack**

Run `pytest -q tests/test_compose_product.py`; expected: existing product boundary tests pass, and any new test failure names the actual unsafe default before configuration changes.

- [ ] **Step 3: Make only the necessary product-default correction**

Keep the root Compose services and default service selection unchanged unless a test exposes an attack/CVE/model automation default. If found, move that service to a distinct `demo` profile in `docker-compose.demo.yml`; preserve service definition and require explicit `--profile demo`.

- [ ] **Step 4: Validate Compose rendering**

Run `docker compose -f docker-compose.yml config --quiet` with a temporary mode-0600 env file pointing only to existing disposable/local test secrets and non-secret required placeholders. Expected: exit 0; the temporary file is removed automatically. The script and runbook never create files under the source checkout for this check.

## Task 6: Write Operator Runbook

**Files:** `deploy/product-deployment-zh.md`, `README.md`

- [ ] **Step 1: Add README deployment entry test**

Add a test asserting `README.md` links to `deploy/product-deployment-zh.md` and documents `bash scripts/product_ci.sh` as the local release gate.

- [ ] **Step 2: Run the documentation test and verify failure**

Run `pytest -q tests/test_compose_product.py -k deployment_entry`; expected: FAIL until the link is added.

- [ ] **Step 3: Add the Chinese runbook**

Document Linux/Docker/Compose version checks; daemon permission diagnosis; secure 0600 secret-file creation without showing secret values; TLS certificate paths; config render; start with the explicit release tag and `--no-build`; health, status, logs, and stop; PostgreSQL backup with `pg_dump --format=custom`, policy backup with `tar --create`, immutable image identification with `docker image inspect`; upgrade with a recorded prior image ID; rollback only when migration compatibility is confirmed; and diagnostics to capture. Link the runbook from README and state explicitly that Compose config rendering is not clean-host acceptance.

- [ ] **Step 4: Verify the README and runbook**

Run `pytest -q tests/test_compose_product.py -k deployment_entry` and `git diff --check`; expected: pass with no whitespace errors.

## Task 7: End-to-End Local Verification

**Files:** implementation files from Tasks 1-6; new evidence under `reports/enterprise-baseline-20261023/product-release-<timestamp>/`

- [ ] **Step 1: Capture a fresh baseline and versions**

The gate writes `environment.json` with commit/tree, Python, uv, Docker Engine, Buildx, Compose, platform, and architecture, plus `product-ci.log`. Confirm the source tree has no changes besides `reports/product-release-*/` evidence directories. Do not copy credentials or prior generated report data.

- [ ] **Step 2: Run focused tests**

Run `pytest -q tests/test_project_release_metadata.py tests/test_compose_product.py tests/test_product_release.py tests/test_product_ci.py`; expected: zero failures.

- [ ] **Step 3: Run the product release gate**

Run `bash scripts/product_ci.sh --output reports/enterprise-baseline-20261023/product-release-<timestamp>`; expected: required checks and image smoke pass, a manifest is written, and optional integration status reflects actual configured endpoints.

- [ ] **Step 4: Verify provenance and secret absence**

Recompute source tree, lock, policy, and image digests and compare with `release-manifest.json`. Scan the manifest and build logs for credential values and assert no match. Run `git diff --check` and verify no existing frozen artifact or pre-existing user change was modified.

- [ ] **Step 5: Record host-acceptance gap**

Write a dated report stating that clean-Linux install, backup/restore, upgrade, and rollback remain pending until a disposable clean host is available. Do not set overall P0-3 to complete while this acceptance is pending.
