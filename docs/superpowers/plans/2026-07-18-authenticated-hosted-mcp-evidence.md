# Authenticated Hosted MCP Evidence Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an isolated Bearer-authenticated Hosted Streamable HTTP MCP evidence path with deterministic local proof and an optional GitHub live smoke that never leaks credentials or enters the offline suite.

**Architecture:** Extend `StreamableHTTPBackend` with a narrowly scoped Bearer provider whose value is applied to every request but excluded from diagnostics. Add a separate authenticated evaluator/manifest/report pipeline that reuses existing probe, drift, provenance, and atomic publication contracts. Keep deterministic local evidence and optional GitHub network evidence in separate scripts, reports, and archive groups.

**Tech Stack:** Python 3.11, `unittest`, existing `httpx`/urllib Streamable HTTP adapters, JSON manifests, shell demo scripts, deterministic GNU tar packaging.

---

### Task 1: Add Bearer Header Injection Without Diagnostic Leakage

**Files:**
- Modify: `traceguard/mcp_http.py:50-112, 1096-1107, listener request header construction`
- Test: `tests/test_mcp_http.py`

- [ ] **Step 1: Write the failing transport tests**

Add tests that construct `StreamableHTTPBackend(..., bearer_token_provider=lambda: "test-bearer")` with injected fake adapters and assert:

```python
def test_bearer_header_is_sent_on_post_get_delete_and_resume(self):
    # initialize POST, listener GET, recovery POST, and DELETE must each carry
    # Authorization: Bearer test-bearer.
    self.assertEqual(self.server.authorization_headers, [
        "Bearer test-bearer", "Bearer test-bearer", "Bearer test-bearer",
        "Bearer test-bearer",
    ])

def test_bearer_value_is_absent_from_snapshots_and_errors(self):
    backend = self.make_backend(token="test-bearer")
    snapshot = backend.transport_evidence_snapshot()
    self.assertTrue(snapshot["auth_configured"])
    self.assertNotIn("test-bearer", repr(snapshot))
    self.assertNotIn("authorization", backend.last_request_headers)
```

- [ ] **Step 2: Run the focused tests and verify RED**

Run: `python -m unittest tests.test_mcp_http -v`

Expected: failure because the constructor has no Bearer provider and request builders do not inject Authorization.

- [ ] **Step 3: Implement the minimal provider contract**

Add an optional callable keyword `bearer_token_provider: Callable[[], str] | None`.
Validate that the provider returns a non-empty plain string at request time, build
`Authorization: Bearer <value>` for POST, listener GET, recovery/retry, and
DELETE, and keep authorization out of `_last_request_headers` and safe snapshots.
When the provider raises, surface the existing sanitized MCP HTTP error types.

- [ ] **Step 4: Run focused and regression tests**

Run: `python -m unittest tests.test_mcp_http tests.test_mcp_http_resilience tests.test_mcp_http_evidence -v`

Expected: all selected tests pass and no existing transport snapshot contract changes.

- [ ] **Step 5: Commit**

```bash
git add traceguard/mcp_http.py tests/test_mcp_http.py
git commit -m "feat: support redacted Bearer auth in HTTP MCP transport"
```

### Task 2: Implement Strict Authenticated Manifest and Env Loader

**Files:**
- Create: `traceguard/authenticated_hosted_mcp.py`
- Create: `demo/authenticated_hosted_mcp_targets.json`
- Test: `tests/test_authenticated_hosted_mcp.py`
- Reuse: `traceguard/live_mcp_credentials.py:load_env_file, select_target_env`

- [ ] **Step 1: Write manifest and loader tests**

Cover schema `authenticated_hosted_mcp_targets.v1`, exact required target fields,
`auth_profile: bearer_env`, valid `required_env`, duplicate-key rejection,
literal token/header/cookie/query rejection, `.env.hosted-mcp` mode `0600`, empty
token rejection, and target-specific env selection. Assert failures contain no
token value.

- [ ] **Step 2: Run the focused tests and verify RED**

Run: `python -m unittest tests.test_authenticated_hosted_mcp.AuthenticatedManifestTests -v`

Expected: import or schema validation failures because the authenticated module and manifest do not exist.

- [ ] **Step 3: Implement the strict loader and public data types**

Define `load_authenticated_manifest(path)`, `validate_authenticated_manifest(payload)`,
`load_authenticated_credentials(env_file, required_env)`, and a safe target
normalizer. Use `load_env_file` without shell evaluation, enforce regular-file
mode `0600`, permit only `bearer_env`, and return an in-memory token provider plus
`credential_state`; never include the token or env variable name in returned
report fields.

Create the committed local manifest with two logical HTTPS targets using
`TRACEGUARD_TEST_BEARER` as the required env name. The local script will inject
that test value in process memory; no env file is committed.

- [ ] **Step 4: Run the focused tests and verify GREEN**

Run: `python -m unittest tests.test_authenticated_hosted_mcp.AuthenticatedManifestTests -v`

Expected: all manifest, mode, redaction, and credential-state tests pass.

- [ ] **Step 5: Commit**

```bash
git add traceguard/authenticated_hosted_mcp.py demo/authenticated_hosted_mcp_targets.json tests/test_authenticated_hosted_mcp.py
git commit -m "feat: add strict authenticated hosted MCP manifest"
```

### Task 3: Build Deterministic Local Authenticated Evidence

**Files:**
- Create: `demo/mock_authenticated_http_mcp_server.py`
- Modify: `traceguard/authenticated_hosted_mcp.py`
- Create: `reports/authenticated-hosted-mcp-eval.json`
- Create: `reports/authenticated-hosted-mcp-eval.html`
- Test: `tests/test_authenticated_hosted_mcp.py`

- [ ] **Step 1: Write local integration tests**

Add stateful and stateless fake server fixtures. Assert the evaluator:

```python
report = build_authenticated_hosted_mcp_eval(
    config_path="demo/authenticated_hosted_mcp_targets.json",
    token_values={"TRACEGUARD_TEST_BEARER": "test-bearer"},
    probe_runner=local_probe_runner,
)
self.assertTrue(report["summary"]["all_passed"])
self.assertEqual(report["summary"]["passed_count"], 2)
self.assertEqual(report["summary"]["provenance_complete_count"], 2)
self.assertEqual(report["summary"]["drift_clean_count"], 2)
```

The fixture must assert benign calls are forwarded, fake-secret calls are
blocked before the backend, both session modes work, all auth-bearing requests
use the test token, and reports omit the token, Authorization, session/event IDs,
raw response bodies, loopback address, and temporary paths.

- [ ] **Step 2: Run the integration tests and verify RED**

Run: `python -m unittest tests.test_authenticated_hosted_mcp.AuthenticatedLocalIntegrationTests -v`

Expected: failure because the local server, evaluator, and report builder are not implemented.

- [ ] **Step 3: Implement the local evaluator and report pair**

Reuse `_probe_target` through an explicit injected backend/probe factory, then
apply authenticated-specific validation for credential state, auth propagation,
decision outcomes, required tools, drift, provenance, and cleanup. Publish JSON
and HTML atomically with a new schema `authenticated_hosted_mcp_eval.v1` and
summary fields `all_passed`, `passed_count`, `failed_count`, `skipped_count`,
`auth_configured_count`, `drift_clean_count`, and `provenance_complete_count`.

Implement the mock server with deterministic tools and explicit checks for the
Bearer value on POST, SSE GET, recovery/retry, and DELETE. It must not write a
database or persistent session state.

- [ ] **Step 4: Run integration and redaction tests**

Run: `python -m unittest tests.test_authenticated_hosted_mcp -v`

Expected: all local stateful/stateless, report redaction, drift, provenance, and cleanup tests pass.

- [ ] **Step 5: Commit**

```bash
git add traceguard/authenticated_hosted_mcp.py demo/mock_authenticated_http_mcp_server.py reports/authenticated-hosted-mcp-eval.json reports/authenticated-hosted-mcp-eval.html tests/test_authenticated_hosted_mcp.py
git commit -m "feat: publish deterministic authenticated hosted MCP evidence"
```

### Task 4: Add CLI and Offline/Network Script Boundaries

**Files:**
- Modify: `traceguard/cli.py`
- Create: `demo/scripts/47_authenticated_hosted_mcp_eval.sh`
- Create: `demo/scripts/48_github_hosted_mcp_smoke.sh`
- Modify: `demo/run_all_demos.sh`
- Test: `tests/test_authenticated_hosted_mcp.py`
- Test: `tests/test_demo_scripts.py`

- [ ] **Step 1: Write CLI and script contract tests**

Assert `authenticated-hosted-mcp-eval` accepts config, env-file, JSON output,
HTML output, and local fixture options; script 47 is deterministic and included
in offline demos; script 48 reads only `.env.hosted-mcp`, returns `0` with a
sanitized skip when credentials are absent, returns non-zero after a credentialed
failure, and is excluded from `run_checks.sh`.

- [ ] **Step 2: Run the focused tests and verify RED**

Run: `python -m unittest tests.test_authenticated_hosted_mcp.AuthenticatedCLITests tests.test_demo_scripts.DemoScriptTests.test_authenticated_hosted_scripts -v`

Expected: failures for the missing CLI command and scripts.

- [ ] **Step 3: Implement the CLI and scripts**

Add the CLI command with safe stderr path reporting and compact stdout summary.
Script 47 starts the deterministic mock and publishes the committed local pair.
Script 48 validates `.env.hosted-mcp` permissions before loading it, invokes the
GitHub target only with the allowlisted `GITHUB_MCP_BEARER_TOKEN`, writes a
separate live report, and preserves the evaluator exit status. Add 48 to the
network-only skip list and keep it out of every offline demo loop.

- [ ] **Step 4: Run CLI/script tests and offline runner**

Run: `python -m unittest tests.test_authenticated_hosted_mcp tests.test_demo_scripts -v`
Then run: `bash run_checks.sh`

Expected: all selected tests and offline checks pass; script 48 is reported as skipped and no public request occurs.

- [ ] **Step 5: Commit**

```bash
git add traceguard/cli.py demo/run_all_demos.sh demo/scripts/47_authenticated_hosted_mcp_eval.sh demo/scripts/48_github_hosted_mcp_smoke.sh tests/test_authenticated_hosted_mcp.py tests/test_demo_scripts.py
git commit -m "feat: add authenticated hosted MCP CLI boundaries"
```

### Task 5: Package Authenticated Evidence and Update Reviewer Claims

**Files:**
- Modify: `traceguard/submission_archive.py`
- Modify: `package_submission.sh`
- Modify: `README.md`
- Modify: `HANDOFF_2026-07-14.md`
- Modify: `docs/design.md`
- Modify: `docs/plan.md`
- Modify: `docs/scoring_matrix.md`
- Modify: `docs/submission_checklist.md`
- Modify: `docs/submission_archive_manifest.md`
- Modify: `docs/test_flow.md`
- Modify: `docs/threat_model.md`
- Test: `tests/test_submission_docs.py`
- Test: `tests/test_demo_scripts.py`

- [ ] **Step 1: Write archive and documentation contract tests**

Require an exact `authenticated_hosted_mcp_evidence` group containing the local
runner, manifest, mock server, script 47, and committed JSON/HTML pair. Require
script 48 to be excluded from archive and offline execution. Require docs to
state `.env.hosted-mcp` is never committed or archived, local evidence is
deterministic, and GitHub live evidence is optional/hard-fail when configured.

- [ ] **Step 2: Run docs/archive tests and verify RED**

Run: `python -m unittest tests.test_submission_docs tests.test_demo_scripts -v`

Expected: failures for the missing archive group, package members, and claims.

- [ ] **Step 3: Add package group and reviewer claims**

Add only local deterministic implementation and reports to the archive group.
Extend the forbidden-member tests to reject `.env.hosted-mcp`, arbitrary secret
env files, runtime DBs, caches, links, special files, and temporary state.
Document the exact authenticated report schema, optional GitHub behavior, and
the separation from credential-free Hosted Streamable HTTP Vendor evidence.

- [ ] **Step 4: Run docs/archive tests and verify GREEN**

Run: `python -m unittest tests.test_submission_docs tests.test_demo_scripts -v`

Expected: selected tests pass and archive membership counts include the new group.

- [ ] **Step 5: Commit**

```bash
git add traceguard/submission_archive.py package_submission.sh README.md HANDOFF_2026-07-14.md docs/design.md docs/plan.md docs/scoring_matrix.md docs/submission_checklist.md docs/submission_archive_manifest.md docs/test_flow.md docs/threat_model.md tests/test_submission_docs.py tests/test_demo_scripts.py
git commit -m "docs: package authenticated hosted MCP evidence"
```

### Task 6: Full Verification and Archive Refresh

**Files:**
- Modify: `dist/traceguard-mcp-submission.tar.gz`
- Modify: `dist/traceguard-mcp-submission-audit.json`
- Modify: `dist/SHA256SUMS`

- [ ] **Step 1: Run the complete offline suite**

Run: `python -m unittest discover -s tests -v`
Then run: `bash run_checks.sh`

Expected: the complete test suite passes with zero failures, all offline scenarios/demos pass, and network-only
scripts 43, 46, and 48 are skipped.

- [ ] **Step 2: Audit local authenticated evidence**

Run:

```bash
python - <<'PY'
import json
from pathlib import Path

report = json.loads(Path("reports/authenticated-hosted-mcp-eval.json").read_text())
assert report["schema_version"] == "authenticated_hosted_mcp_eval.v1"
assert report["summary"]["all_passed"] is True
assert report["summary"]["failed_count"] == 0
serialized = Path("reports/authenticated-hosted-mcp-eval.json").read_text() + Path("reports/authenticated-hosted-mcp-eval.html").read_text()
for forbidden in ("test-bearer", "Authorization", "Mcp-Session-Id", "Last-Event-ID", ".env.hosted-mcp", "127.0.0.1", "/tmp/"):
    assert forbidden not in serialized, forbidden
print(report["summary"])
PY
```

Expected: assertions pass and only the safe summary is printed.

- [ ] **Step 3: Build and audit the deterministic archive**

Run:

```bash
bash package_submission.sh
python -m traceguard.cli submission-archive-audit dist/traceguard-mcp-submission.tar.gz --out dist/traceguard-mcp-submission-audit.json
(cd dist && sha256sum -c SHA256SUMS)
```

Expected: audit `ok: true`, exact authenticated group complete, and no missing,
forbidden, unsafe, duplicate, secret, runtime, link, or temporary members.

- [ ] **Step 4: Verify deterministic bytes and final state**

Run packaging and audit twice, compare archive/audit SHA-256 values, run
`git diff --check`, and confirm `git status --short` contains only intentional
final artifacts before committing the refreshed archive and checksums.

- [ ] **Step 5: Commit**

```bash
git add dist/traceguard-mcp-submission.tar.gz dist/traceguard-mcp-submission-audit.json dist/SHA256SUMS
git commit -m "chore: refresh authenticated hosted MCP archive"
```

### Task 7: Final Review

- [ ] **Step 1: Review the complete branch diff from `main`**

Check all credential paths, report redaction, optional/hard-failure behavior,
offline exclusions, archive membership, and documentation claims. Findings are
ordered by severity and resolved before completion.

- [ ] **Step 2: Run final verification**

Run: `python -m unittest discover -s tests -v`
Run: `bash run_checks.sh`
Run: `(cd dist && sha256sum -c SHA256SUMS)`

Expected: all tests and offline checks pass, checksums verify, worktree is clean,
and `.env.hosted-mcp` is absent from git and the archive.

- [ ] **Step 3: Commit any final documentation/archive corrections**

```bash
git status --short
git log --oneline -8
git ls-files | grep -E '(^|/)\.env($|\.)' || true
```

Expected: no credential env file is tracked and the authenticated archive group
contains only the deterministic evidence files named in Task 5.
