# Live Third-Party MCP Matrix Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add and execute a version-pinned three-target live MCP evaluation that produces separate, auditable JSON/HTML evidence.

**Architecture:** A dedicated `traceguard.live_mcp` orchestration module validates a live manifest, captures safe environment/package metadata, and calls the existing MCP ecosystem probe once per target behind injected command/probe interfaces. It catches failures per target, writes evidence unconditionally, and leaves bundled mock schemas and commands unchanged.

**Tech Stack:** Python 3.11 standard library, `unittest`, MCP stdio JSON-RPC, npm/npx, uvx/PyPI, Bash

---

### Task 1: Version-Pinned Live Manifest Validation

**Files:**
- Create: `demo/live_mcp_targets.json`
- Create: `tests/test_live_mcp.py`
- Create: `traceguard/live_mcp.py`

- [ ] **Step 1: Write failing validation tests**

Add tests that load a minimal `live_mcp_targets.v1` document, accept exact npm/PyPI versions, reject `latest`, reject a launcher without the requested version, and reject duplicate target names.

```python
class LiveMCPManifestTests(unittest.TestCase):
    def test_validate_manifest_accepts_exact_versions(self):
        rows = validate_live_manifest(valid_manifest())
        self.assertEqual([row["requested_version"] for row in rows], ["2026.7.10"])

    def test_validate_manifest_rejects_mutable_version(self):
        payload = valid_manifest()
        payload["targets"][0]["requested_version"] = "latest"
        with self.assertRaisesRegex(ValueError, "exact version"):
            validate_live_manifest(payload)

    def test_validate_manifest_requires_version_in_launcher(self):
        payload = valid_manifest()
        payload["targets"][0]["args"][1] = "@modelcontextprotocol/server-filesystem"
        with self.assertRaisesRegex(ValueError, "launcher"):
            validate_live_manifest(payload)
```

- [ ] **Step 2: Run tests and verify RED**

Run: `python -m unittest tests.test_live_mcp.LiveMCPManifestTests -v`

Expected: import failure because `traceguard.live_mcp` does not exist.

- [ ] **Step 3: Implement manifest validation and the pinned manifest**

Expose:

```python
def load_live_manifest(path: str | Path) -> list[dict[str, Any]]: ...
def validate_live_manifest(payload: dict[str, Any]) -> list[dict[str, Any]]: ...
```

The manifest must pin:

```text
@modelcontextprotocol/server-filesystem@2026.7.10
@modelcontextprotocol/server-memory@2026.7.4
mcp-server-fetch==2026.7.10
```

Use `npx -y` for npm launchers and `uvx --from ... mcp-server-fetch` for fetch. Add lifecycle, safe, and guarded smoke calls described in the approved design.

- [ ] **Step 4: Run validation tests and verify GREEN**

Run: `python -m unittest tests.test_live_mcp.LiveMCPManifestTests -v`

Expected: all manifest tests pass.

- [ ] **Step 5: Commit**

```bash
git add demo/live_mcp_targets.json traceguard/live_mcp.py tests/test_live_mcp.py
git commit -m "feat: define pinned live MCP target manifest"
```

### Task 2: Fault-Isolated Live Evidence Builder

**Files:**
- Modify: `traceguard/live_mcp.py`
- Modify: `tests/test_live_mcp.py`

- [ ] **Step 1: Write failing builder tests with injected fakes**

Test an all-pass matrix and a matrix whose second probe raises `RuntimeError("startup failed")`. Assert:

```python
self.assertEqual(report["schema_version"], "live_third_party_mcp_eval.v1")
self.assertEqual(report["summary"]["passed_count"], 3)
self.assertTrue(report["summary"]["all_passed"])
self.assertEqual(report["targets"][0]["requested_version"], "2026.7.10")
self.assertEqual(report["targets"][0]["resolved_version"], "2026.7.10")
self.assertNotIn("env", json.dumps(report).lower())
```

For failure isolation assert the report still has three rows, one `status: failed`, error stage `probe`, and `all_passed: false`.

- [ ] **Step 2: Run builder tests and verify RED**

Run: `python -m unittest tests.test_live_mcp.LiveMCPBuilderTests -v`

Expected: failure because `build_live_mcp_eval` is missing.

- [ ] **Step 3: Implement command runner, environment summary, version resolution, and builder**

Expose:

```python
CommandRunner = Callable[[list[str]], str]
ProbeRunner = Callable[[dict[str, Any], str], dict[str, Any]]

def build_live_mcp_eval(
    *,
    config_path: str,
    policy_path: str = "policies/default.yaml",
    out_path: str | None = None,
    html_out_path: str | None = None,
    command_runner: CommandRunner | None = None,
    probe_runner: ProbeRunner | None = None,
) -> dict[str, Any]: ...
```

Use `subprocess.run(..., timeout=30, capture_output=True, text=True, check=True)` for safe version commands. Resolve npm with `npm view <package>@<version> version --json`; resolve PyPI with `python -m pip index versions <package>` and require the requested version to be listed. Capture only platform/Python/Node/npm/npx/uv version strings. Default probing delegates to `traceguard.mcp_ecosystem._probe_target`.

- [ ] **Step 4: Implement separate live HTML rendering**

Expose `write_live_mcp_eval_html(report, path)` with heading `TraceGuard Live Third-Party MCP Eval`, summary cards, target/package/version/status/decision/drift/provenance columns, and sanitized failure details.

- [ ] **Step 5: Run builder/report tests and verify GREEN**

Run: `python -m unittest tests.test_live_mcp -v`

Expected: all tests pass without network access.

- [ ] **Step 6: Commit**

```bash
git add traceguard/live_mcp.py tests/test_live_mcp.py
git commit -m "feat: build fault-isolated live MCP evidence"
```

### Task 3: CLI And Explicit Network Demo

**Files:**
- Modify: `traceguard/cli.py`
- Create: `demo/scripts/43_live_third_party_mcp_eval.sh`
- Modify: `tests/test_live_mcp.py`
- Modify: `tests/test_demo_scripts.py`

- [ ] **Step 1: Write failing CLI and executable-script tests**

Patch `traceguard.cli.build_live_mcp_eval` to return all-pass and failed reports. Assert `_live_mcp_eval` prints JSON and raises `SystemExit(2)` only for the failed report. Add script `43` to the executable file inventory test.

- [ ] **Step 2: Run focused tests and verify RED**

Run: `python -m unittest tests.test_live_mcp.LiveMCPCLITests tests.test_demo_scripts.DemoScriptTests.test_demo_scripts_are_executable -v`

Expected: failures because the CLI handler and script do not exist.

- [ ] **Step 3: Add CLI parser/handler and demo script**

CLI:

```text
python -m traceguard.cli live-mcp-eval \
  --config demo/live_mcp_targets.json \
  --out reports/live-third-party-mcp-eval.json \
  --html-out reports/live-third-party-mcp-eval.html
```

The handler always prints/writes the report, then raises `SystemExit(2)` when `summary.all_passed` is false. The executable demo invokes the CLI and uses Python JSON parsing to print requested/resolved versions, serverInfo, decision, drift, and provenance status.

- [ ] **Step 4: Run focused tests and verify GREEN**

Run: `python -m unittest tests.test_live_mcp tests.test_demo_scripts.DemoScriptTests.test_demo_scripts_are_executable -v`

Expected: all tests pass offline.

- [ ] **Step 5: Commit**

```bash
git add traceguard/cli.py demo/scripts/43_live_third_party_mcp_eval.sh tests/test_live_mcp.py tests/test_demo_scripts.py
git commit -m "feat: expose live third-party MCP evaluation"
```

### Task 4: Execute And Stabilize The Real Matrix

**Files:**
- Generate: `reports/live-third-party-mcp-eval.json`
- Generate: `reports/live-third-party-mcp-eval.html`
- Potentially modify: `demo/live_mcp_targets.json`
- Potentially modify: `traceguard/live_mcp.py`
- Test: `tests/test_live_mcp.py`

- [ ] **Step 1: Run the networked matrix**

Run: `bash demo/scripts/43_live_third_party_mcp_eval.sh`

Expected: exact packages download/execute, three report rows are written, and failures retain diagnostic evidence.

- [ ] **Step 2: Diagnose any real-server incompatibility systematically**

For each failed target, inspect its stage/message and run the pinned launcher with `--help` or a minimal initialize/tools-list exchange. Add a failing offline regression test before changing manifest normalization or orchestration behavior.

- [ ] **Step 3: Re-run until the required live matrix passes**

Run: `bash demo/scripts/43_live_third_party_mcp_eval.sh`

Expected: `passed_count: 3`, `failed_count: 0`, `all_passed: true`; all three targets have nonempty server name/version, tools/list hash, tool schema hashes, drift checked, and complete provenance.

- [ ] **Step 4: Commit live evidence**

```bash
git add demo/live_mcp_targets.json traceguard/live_mcp.py tests/test_live_mcp.py reports/live-third-party-mcp-eval.json reports/live-third-party-mcp-eval.html
git commit -m "test: record live third-party MCP matrix"
```

### Task 5: Package And Document Live Evidence

**Files:**
- Modify: `README.md`
- Modify: `HANDOFF_2026-07-14.md`
- Modify: `docs/test_flow.md`
- Modify: `docs/submission_checklist.md`
- Modify: `docs/submission_archive_manifest.md`
- Modify: `docs/scoring_matrix.md`
- Modify: `package_submission.sh`
- Modify: `traceguard/submission_archive.py`
- Modify: `tests/test_demo_scripts.py`
- Regenerate: `dist/traceguard-mcp-submission.tar.gz`
- Regenerate: `dist/traceguard-mcp-submission-audit.json`
- Regenerate: `dist/SHA256SUMS`

- [ ] **Step 1: Write failing archive requirement tests**

Require `traceguard/live_mcp.py`, `demo/live_mcp_targets.json`, `demo/scripts/43_live_third_party_mcp_eval.sh`, and both live report artifacts in a new `live_mcp_evidence` archive group and in `package_submission.sh`.

- [ ] **Step 2: Run archive tests and verify RED**

Run: `python -m unittest tests.test_demo_scripts -v`

Expected: failures for missing live evidence requirements.

- [ ] **Step 3: Update packaging and reviewer documentation**

Add the new source/manifest/script/artifacts to required files and tar inputs. Document exactly three live stdio targets with pinned versions and keep the five bundled mock targets as a separate count. Update the handoff with the live run status and evidence paths.

- [ ] **Step 4: Run focused tests and verify GREEN**

Run: `python -m unittest tests.test_demo_scripts tests.test_submission_docs -v`

Expected: all focused tests pass, with package tests writing only isolated temporary archives.

- [ ] **Step 5: Run the full offline gate**

Run: `bash run_checks.sh`

Expected: all tests, 60 scenarios, and offline demos pass. Script `43` remains excluded from `demo/run_all_demos.sh` because it is explicitly networked.

- [ ] **Step 6: Repackage, audit, and checksum**

```bash
bash package_submission.sh
python -m traceguard.cli submission-archive-audit dist/traceguard-mcp-submission.tar.gz --out dist/traceguard-mcp-submission-audit.json
```

Then from `dist/`:

```bash
sha256sum traceguard-mcp-submission.tar.gz traceguard-mcp-submission-audit.json > SHA256SUMS
sha256sum -c SHA256SUMS
```

Expected: archive audit `ok: true`, no missing/forbidden files, and both checksums report `OK`.

- [ ] **Step 7: Commit documentation and refreshed archive**

```bash
git add README.md HANDOFF_2026-07-14.md docs package_submission.sh traceguard/submission_archive.py tests/test_demo_scripts.py dist
git commit -m "docs: package live MCP evaluation evidence"
```

### Task 6: Final Verification And Integration

**Files:**
- Verify only

- [ ] **Step 1: Run committed-state verification serially**

```bash
python -m unittest discover -s tests -v
python -m traceguard.cli submission-archive-audit dist/traceguard-mcp-submission.tar.gz
```

Then run `sha256sum -c SHA256SUMS` from `dist/` and verify the archive hash is unchanged by unit tests.

- [ ] **Step 2: Verify Git state and evidence summary**

Run: `git status --short --branch && git log --oneline --decorate -8`

Expected: clean feature branch; live report has three passed targets and no bundled `mock-*` target names.

- [ ] **Step 3: Complete the branch**

Use `superpowers:finishing-a-development-branch`, merge locally after approval, rerun the serial verification on `main`, and remove the worktree/feature branch.
