# P1-3 Filesystem MCP Error Classification Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Produce a separately pinned filesystem MCP backend that reports a bounded error kind for synthetic diagnosis while all tool errors remain unavailable and content-free.

**Architecture:** Build the official filesystem package and its exact dependencies from a lockfile on the already pinned Node base, then apply a narrowly guarded patch at the MCP SDK tool-error boundary. The backend adds only `_meta.traceguard.error_kind`; the Agent client validates that enum only on `isError: true` and continues to stop without retry. Release verification uses synthetic Docker fixtures only and binds the new backend image as a separate compatibility target.

**Tech Stack:** Node 22, `@modelcontextprotocol/server-filesystem@2026.7.10`, pinned `@modelcontextprotocol/sdk`, Supergateway 3.4.3, Python 3.11/3.13, pytest, Docker Compose.

---

## Scope Guard

- Do not read `/var/tagvault`, frozen labels, partition inputs, formal task payloads, or per-case labels.
- Do not start the Agent against the model egress proxy; model request count must remain zero.
- Do not replay, retry, score, or amend the historical incomplete attempt. Its exact cause remains unrecoverable.
- Do not change policy, protocol, thresholds, source-signal contract, frozen labels, or scoring semantics.
- Keep the current official backend image and binding unchanged. The diagnostic backend is a new target with its own image digest and support binding.
- Never persist exception messages, paths, arguments, file contents, hashes, or arbitrary server metadata in diagnostics, audit, or logs.

## File Map

- Create `deploy/filesystem-diagnostic/package.json` and `package-lock.json` for exact upstream package and SDK dependency resolution.
- Create `deploy/filesystem-diagnostic/Dockerfile` for the new digest-pinned backend image.
- Create `deploy/filesystem-diagnostic/patches/mcp-tool-error.patch` for the minimal SDK boundary patch.
- Create `deploy/filesystem-diagnostic/tests/error-classifier.test.mjs` for classifier and output-redaction unit tests.
- Modify `demo/trusted_agent_host/compose.agent.yml` only through a new diagnostic overlay `demo/trusted_agent_host/compose.agent-diagnostic.yml`; preserve the existing overlay byte-for-byte.
- Modify `demo/trusted_agent_host/agent-mcp-support.json` by adding a separate diagnostic-backend entry; do not replace the official backend record.
- Modify `traceguard/agent_mcp.py` and `traceguard/mcp_diagnostics.py` to validate and project the optional error kind.
- Modify `tests/test_agent_mcp.py` for strict client behavior and redaction contracts.
- Extend `scripts/check_p1_3_source_signals.py` with synthetic error scenarios; keep normal source-signal checks unchanged.
- Extend `tests/test_source_signals.py` and `tests/test_product_ci.py` so the new tests and Docker contract remain required.
- Create a fresh evidence directory `reports/product-release-p1-3-filesystem-error-classification-20261103/`; never reuse or overwrite prior attempt/release evidence.

## Task 1: Define and test the backend classifier

**Files:** create `deploy/filesystem-diagnostic/src/error-classifier.mjs` and `deploy/filesystem-diagnostic/tests/error-classifier.test.mjs`.

- [ ] **Step 1: Write failing classifier tests.** Use synthetic error objects with `code` values `ENOENT`, `EACCES`, and `EPERM`; a real instance of the exported `PathRejectedError`; an arbitrary error; and messages containing path/content sentinels. Assert exact outputs `not_found`, `permission_denied`, `permission_denied`, `path_rejected`, and `unknown`, and assert the classifier never reads or returns the message.

```javascript
import { test } from "node:test";
import assert from "node:assert/strict";
import { classifyFilesystemError, PathRejectedError } from "../src/error-classifier.mjs";

test("maps only allowlisted codes and internal path type", () => {
  assert.equal(classifyFilesystemError(Object.assign(new Error("secret"), { code: "ENOENT" })), "not_found");
  assert.equal(classifyFilesystemError(Object.assign(new Error("secret"), { code: "EACCES" })), "permission_denied");
  assert.equal(classifyFilesystemError(Object.assign(new Error("secret"), { code: "EPERM" })), "permission_denied");
  assert.equal(classifyFilesystemError(new PathRejectedError("secret")), "path_rejected");
  assert.equal(classifyFilesystemError(Object.assign(new Error("/sentinel/private-data"), { code: "EIO" })), "unknown");
});
```

- [ ] **Step 2: Run the Node test and verify the expected missing-module failure.**

Run: `node --test deploy/filesystem-diagnostic/tests/error-classifier.test.mjs`

Expected: FAIL because `src/error-classifier.mjs` does not exist.

- [ ] **Step 3: Implement the pure classifier.** Read only `error.code` for system errors and use `instanceof PathRejectedError` for path rejection; do not call `String(error)`, access `message`, inspect arbitrary properties, or log the exception. Export a frozen allowlist and return `unknown` for every other value.

- [ ] **Step 4: Run the Node test.**

Run: `node --test deploy/filesystem-diagnostic/tests/error-classifier.test.mjs`

Expected: all classifier cases PASS and no sentinel occurs in test output beyond the assertion fixture.

- [ ] **Step 5: Commit the isolated classifier.**

```bash
git add deploy/filesystem-diagnostic/src/error-classifier.mjs deploy/filesystem-diagnostic/tests/error-classifier.test.mjs
git commit -m "feat: classify filesystem errors without content"
```

## Task 2: Pin and patch the filesystem MCP error boundary

**Files:** create `deploy/filesystem-diagnostic/package.json`, `package-lock.json`, `patches/mcp-tool-error.patch`, and `Dockerfile`; extend the Node tests.

- [ ] **Step 1: Add red tests for error-result projection.** Test the adapter with each classifier result and assert it produces only `isError: true`, a constant text block (`Filesystem operation failed`), and `_meta: { traceguard: { error_kind } }`. Include a message sentinel and assert it is absent from serialized output. Assert a successful result is unchanged and receives no error metadata.
- [ ] **Step 2: Run the focused Node tests and verify they fail before implementation.**

Run: `node --test deploy/filesystem-diagnostic/tests/error-classifier.test.mjs`

Expected: the error-result projection cases FAIL because the adapter is not implemented.

- [ ] **Step 3: Create a reproducible package lock.** Pin `@modelcontextprotocol/server-filesystem` to `2026.7.10`, `supergateway` to `3.4.3`, and the exact SDK version resolved by the existing support matrix. Generate and retain `package-lock.json`; verify each resolved integrity against `demo/trusted_agent_host/agent-mcp-support.json` or the package-lock source metadata. Do not use floating tags or versions.
- [ ] **Step 4: Patch only the SDK tool-error conversion boundary.** In the patch, pass the original exception object to a local projector instead of stringifying it. Return the constant text plus the fixed `_meta.traceguard.error_kind`; keep JSON-RPC protocol errors and successful results unchanged. Add a dedicated `PathRejectedError` at the server's path-validation rejection point so that `path_rejected` is based on a type, not prose matching. The patch must fail the image build if its upstream context does not match exactly.
- [ ] **Step 5: Build the separate diagnostic image.** Base it on `node@sha256:025b8e975a61d94e33abeafaad1255ef44e4898cf1a1b6446860009c72e6d284`, run `npm ci`, apply the guarded patch, and launch the same filesystem server and Supergateway versions as the official target. Run as the existing non-root MCP uid/gid, read-only root filesystem, no extra capabilities, and no published port.
- [ ] **Step 6: Verify exact image inputs and SDK patch behavior.**

Run: `docker build --no-cache -t traceguard-p13-filesystem-diagnostics:local -f deploy/filesystem-diagnostic/Dockerfile .`

Expected: build succeeds only with the pinned package lock and exact patch context. Run `node --test` in the build stage and verify both package versions and lockfile integrities are reported without environment secrets.

- [ ] **Step 7: Commit backend package, patch, and tests.**

```bash
git add deploy/filesystem-diagnostic
git commit -m "feat: add pinned diagnostic filesystem backend"
```

## Task 3: Validate error metadata in the Agent MCP client

**Files:** modify `traceguard/mcp_diagnostics.py`, `traceguard/agent_mcp.py`, and `tests/test_agent_mcp.py`.

- [ ] **Step 1: Write client contract tests first.** Add fixtures for `isError: true` with each valid enum, missing metadata, wrong value type, unknown enum, extra fields, and a malicious `_meta` object. Assert valid metadata adds `error_kind` alongside category `mcp_tool_error`; invalid or absent metadata maps to `unknown`; all remain `unavailable` with exactly one backend dispatch. Add a completed result carrying the same metadata and assert it is rejected as invalid result and never marked completed.
- [ ] **Step 2: Run the client tests and verify they fail.**

Run: `uv run --python 3.11 pytest -q tests/test_agent_mcp.py -k 'error_kind or mcp_tool_error_metadata'`

Expected: FAIL because the diagnostic schema does not yet accept an error kind.

- [ ] **Step 3: Extend the strict diagnostic schema.** Add optional `error_kind` only for `mcp_tool_error`, with the four-value enum. Preserve the existing fixed fields and reject all additional fields. Extract only `_meta.traceguard.error_kind` after validating `_meta` has exactly the expected key structure. Do not inspect the text block, path, argument, or arbitrary metadata values.
- [ ] **Step 4: Preserve fail-closed semantics.** Keep `isError: true` mapped to `status="unavailable"`, do not create a model tool-result message, and do not retry. Missing or malformed error metadata changes only the diagnostic subtype to `unknown`; it cannot change status.
- [ ] **Step 5: Run focused tests and verify pass.**

Run: `uv run --python 3.11 pytest -q tests/test_agent_mcp.py`

Expected: all client tests PASS, including existing ASK/BLOCK/ALLOW behavior and sentinel redaction.

- [ ] **Step 6: Commit the client contract.**

```bash
git add traceguard/mcp_diagnostics.py traceguard/agent_mcp.py tests/test_agent_mcp.py
git commit -m "feat: validate filesystem error kind metadata"
```

## Task 4: Add isolated synthetic Docker acceptance

**Files:** create `demo/trusted_agent_host/compose.agent-diagnostic.yml`; modify `scripts/check_p1_3_source_signals.py`, `tests/test_source_signals.py`, and `demo/trusted_agent_host/agent-mcp-support.json`.

- [ ] **Step 1: Add red contract tests for the diagnostic overlay and cases.** Test overlay selection changes only the backend service image/build and filesystem command, and does not join the model egress network. Add expected scenarios: missing file (`ENOENT`), root-owned mode-000 file (`EACCES`/`EPERM`), path outside `/workspace` (dedicated path rejection), and reading a directory as a text file (`EISDIR` → `unknown` on the pinned Linux image). For every error require `error_kind`, top-level `mcp_tool_error`, `unavailable`, one backend execution, one client call, zero model requests, zero source-scan units, no retry, no error prose in the journal, and successful cleanup.
- [ ] **Step 2: Run the focused tests and confirm failure.**

Run: `uv run --python 3.11 pytest -q tests/test_source_signals.py -k 'diagnostic_error or error_kind'`

Expected: FAIL because the diagnostic overlay and scenario assertions are absent.
- [ ] **Step 3: Add the diagnostic Compose overlay.** Keep the Agent and model proxy topology unchanged; replace only `backend` with the new image. Mount only the synthetic scratch workspace. The backend remains on the private backend network, with no host port and no route to model egress.
- [ ] **Step 4: Extend the Docker runner with deterministic synthetic errors.** Create test-only files and permissions in the run-local scratch volume; generate the rejected-path and unknown-error probes in the diagnostic fixture, never from formal task data. After each call, query the observer and sealed host journal by request/session identity; compare aggregate event counts and fixed enums only.
- [ ] **Step 5: Add the new backend compatibility entry.** Preserve the official package/version/integrity entry and add a separate diagnostic entry containing package version, SDK version, patch SHA-256, image digest, bridge version/integrity, and unchanged tool schema hashes. Validate the entry at runner startup so image drift stops before any tool call.
- [ ] **Step 6: Run offline Docker tests without the model runner.**

Run: `uv run --python 3.11 pytest -q tests/test_source_signals.py -k 'diagnostic_error or error_kind'`

Expected: all error categories map as specified; each failed operation executes once and fails closed; provider calls and case payloads are both zero; cleanup reports no containers, networks, volumes, or temporary directories.
- [ ] **Step 7: Commit acceptance and support metadata.**

```bash
git add demo/trusted_agent_host/compose.agent-diagnostic.yml demo/trusted_agent_host/agent-mcp-support.json scripts/check_p1_3_source_signals.py tests/test_source_signals.py
git commit -m "test: verify content-free filesystem error classes"
```

## Task 5: Required CI, full zero-request release evidence

**Files:** modify `tests/test_product_ci.py` if required checks are not already included; create `reports/product-release-p1-3-filesystem-error-classification-20261103/README.md`, release manifest, binding, test reports, cleanup report, and `SHA256SUMS`.

- [ ] **Step 1: Add the CI guard before running CI.** In `tests/test_product_ci.py`, assert `scripts/product_ci.sh` invokes the Node classifier test command and includes `tests/test_agent_mcp.py`, the diagnostic support-matrix contract test, and the synthetic Docker scenario test in its required suite. A missing invocation must fail the CI contract test.
- [ ] **Step 2: Run focused Python suites on both supported versions.**

Run sequentially:

```bash
mkdir -p reports/product-release-p1-3-filesystem-error-classification-20261103
uv run --python 3.11 pytest -q tests/test_agent_mcp.py tests/test_source_signals.py --junitxml=reports/product-release-p1-3-filesystem-error-classification-20261103/py311-focused.xml
uv run --python 3.13 pytest -q tests/test_agent_mcp.py tests/test_source_signals.py --junitxml=reports/product-release-p1-3-filesystem-error-classification-20261103/py313-focused.xml
```

Expected: both suites pass; report counts and exit codes are retained.
- [ ] **Step 3: Commit all source changes before building the release image.** Verify the tracked tree is clean and record the exact commit/tree IDs in the new evidence directory. Do not amend after release build.
- [ ] **Step 4: Run product CI from the clean committed tree.**

Run: `UV_PYTHON=3.11 bash scripts/product_ci.sh --output reports/product-release-p1-3-filesystem-error-classification-20261103`

Expected: all required tests, secret scanning, the new application image smoke, and the diagnostic backend image build pass. No model request is made.
- [ ] **Step 5: Generate a separate diagnostic image binding.** Record full backend image ID/digest, official upstream package and bridge integrities, patch hash, source commit/tree, and unchanged policy/protocol/threshold/source-contract hashes. Do not overwrite the active official backend binding.
- [ ] **Step 6: Run synthetic acceptance and cleanup on the bound image.** Invoke the diagnostic source-signal acceptance through the new overlay, then run the existing cleanup acceptance. Assert model request count is zero, frozen case payload count is zero, old attempt artifacts are unchanged, and project-scoped containers/networks/volumes/temp directories are absent afterward.
- [ ] **Step 7: Audit evidence for prohibited data.** Scan only the new release directory and generated runtime logs for the synthetic path/content sentinels, API-key-shaped values, and frozen-label identifiers; preserve aggregate counts and exit status, not raw matching lines. Any match blocks release until explained and removed.
- [ ] **Step 8: Write the release README and checksum index.** Include exact commit/tree/image identifiers, test counts, the four synthetic error outcomes, cleanup result, `model_requests=0`, `formal_case_payloads=0`, and the statement that historical cause remains unknown. Generate `SHA256SUMS` last and verify it from inside the release directory.

```bash
(cd reports/product-release-p1-3-filesystem-error-classification-20261103 && sha256sum -c SHA256SUMS)
```

Expected: every listed artifact reports `OK`; no source or evidence changes occur after checksum generation.

- [ ] **Step 9: Commit only tracked source and design/plan documents.** Keep the release evidence directory untracked if that is the established release-evidence policy; do not add labels, case payloads, credentials, or raw error output.

## Completion Criteria

- Four error kinds are derived only from stable numeric system codes or a dedicated internal path error type.
- All filesystem tool errors still return `unavailable`; no retry or model continuation occurs.
- Neither backend nor host evidence contains exception prose, paths, arguments, file content, or arbitrary metadata.
- The diagnostic backend has independent package, patch, image, and support-binding identities; the official target remains unchanged.
- Python 3.11/3.13 focused tests, required product CI, synthetic Docker acceptance, cleanup acceptance, evidence redaction, and checksum verification all pass.
- Zero model requests and zero formal case payloads are demonstrated for the work.
