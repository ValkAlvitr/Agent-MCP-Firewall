# Six-Category Live MCP Matrix Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Expand the pinned live MCP matrix to real filesystem, memory, fetch, browser, database, and GitHub servers with optional credential handling and auditable three-state evidence.

**Architecture:** Keep `traceguard.live_mcp` as the orchestration and reporting boundary, add focused credential and fixture helpers, and reuse the existing MCP ecosystem probe for protocol, decision, drift, and provenance capture. Manifest v2 describes required/optional targets and OCI pins; injected fakes keep all automated tests offline while script 43 remains the only real network entrypoint.

**Tech Stack:** Python 3.11 standard library, `unittest`, MCP stdio JSON-RPC, npm/npx, uvx/PyPI, SQLite, Docker/OCI, Bash

---

### Task 1: Manifest V2 And Strict Credential Loading

**Files:**
- Create: `traceguard/live_mcp_credentials.py`
- Modify: `traceguard/live_mcp.py`
- Modify: `tests/test_live_mcp.py`

- [ ] **Step 1: Write failing v2 manifest and credential tests**

Add `LiveMCPManifestV2Tests` and `LiveMCPCredentialTests`. Use temporary files with explicit modes and assert:

```python
def test_v2_accepts_pinned_oci_digest(self) -> None:
    payload = valid_v2_manifest()
    rows = validate_live_manifest(payload)
    self.assertEqual(rows[0]["package_ecosystem"], "oci")
    self.assertEqual(rows[0]["required_env"], ["GITHUB_PERSONAL_ACCESS_TOKEN"])

def test_v2_rejects_oci_tag_without_digest(self) -> None:
    payload = valid_v2_manifest()
    payload["targets"][0].pop("image_digest")
    with self.assertRaisesRegex(ValueError, "image_digest"):
        validate_live_manifest(payload)

def test_load_env_file_rejects_group_readable_secret_file(self) -> None:
    path = self.write_env("GITHUB_PERSONAL_ACCESS_TOKEN=unit-secret\n", mode=0o640)
    with self.assertRaisesRegex(ValueError, "chmod 600"):
        load_env_file(path)

def test_select_target_env_forwards_only_declared_names(self) -> None:
    selected = select_target_env(
        {"GITHUB_PERSONAL_ACCESS_TOKEN": "unit-secret", "UNDECLARED": "no"},
        ["GITHUB_PERSONAL_ACCESS_TOKEN"],
    )
    self.assertEqual(selected, {"GITHUB_PERSONAL_ACCESS_TOKEN": "unit-secret"})
```

Also keep the existing v1 acceptance tests unchanged, and reject duplicate dotenv keys, invalid names, interpolation syntax, and command substitution syntax.

- [ ] **Step 2: Run the tests and verify RED**

Run: `python -m unittest tests.test_live_mcp.LiveMCPManifestV2Tests tests.test_live_mcp.LiveMCPCredentialTests -v`

Expected: import failures for `traceguard.live_mcp_credentials` and v2 validation failures.

- [ ] **Step 3: Implement the credential helper**

Create these exact public functions:

```python
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

def load_env_file(path: str | Path) -> dict[str, str]:
    env_path = Path(path)
    if env_path.stat().st_mode & 0o077:
        raise ValueError(f"Credential env file must not be group/other accessible; run chmod 600 {env_path.name}.")
    values: dict[str, str] = {}
    for line_number, raw in enumerate(env_path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(f"Invalid dotenv record at line {line_number}.")
        name, value = (part.strip() for part in line.split("=", 1))
        if not _ENV_NAME.fullmatch(name) or name in values:
            raise ValueError(f"Invalid or duplicate dotenv key at line {line_number}.")
        if "$(" in value or "`" in value or "${" in value:
            raise ValueError(f"Dotenv interpolation is not supported at line {line_number}.")
        values[name] = value[1:-1] if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'" else value
    return values

def select_target_env(values: Mapping[str, str], required_names: Sequence[str]) -> dict[str, str]:
    return {name: values[name] for name in required_names if values.get(name)}

def redact_secrets(value: str, secrets: Iterable[str]) -> str:
    result = value
    for secret in sorted((item for item in secrets if item), key=len, reverse=True):
        result = result.replace(secret, "[redacted]")
    return result
```

- [ ] **Step 4: Extend manifest validation without breaking v1**

Accept `live_mcp_targets.v1` and `.v2`. For v2, normalize `required` to a boolean, `required_env` to a list of valid names, and accept ecosystems `npm`, `pypi`, and `oci`. Require OCI fields:

```json
{
  "package_ecosystem": "oci",
  "package_name": "ghcr.io/github/github-mcp-server",
  "requested_version": "v1.6.0",
  "image_digest": "sha256:2b0c48b070f61e9d3969269ead600f62d00fb237b60ac849ef3d166ee7de9ad3"
}
```

Require the digest-qualified image string in launcher arguments and reject `latest` or a malformed SHA-256.

- [ ] **Step 5: Run tests and verify GREEN**

Run: `python -m unittest tests.test_live_mcp.LiveMCPManifestTests tests.test_live_mcp.LiveMCPManifestV2Tests tests.test_live_mcp.LiveMCPCredentialTests -v`

Expected: all selected tests pass without network access.

- [ ] **Step 6: Commit**

```bash
git add traceguard/live_mcp_credentials.py traceguard/live_mcp.py tests/test_live_mcp.py
git commit -m "feat: validate credential-aware live MCP manifests"
```

### Task 2: Three-State Evaluation And Secret-Safe Evidence

**Files:**
- Modify: `traceguard/live_mcp.py`
- Modify: `traceguard/cli.py`
- Modify: `tests/test_live_mcp.py`

- [ ] **Step 1: Write failing status, redaction, and CLI tests**

Add injected availability and probe fakes. Assert one optional missing-token row is skipped, while a present-token probe error is failed:

```python
def test_optional_missing_credential_is_skipped(self) -> None:
    report = self.build_v2(env_values={})
    github = next(row for row in report["targets"] if row["category"] == "github")
    self.assertEqual(github["status"], "skipped")
    self.assertEqual(github["credential_state"], "missing")
    self.assertTrue(report["summary"]["all_required_passed"])

def test_present_optional_credential_probe_failure_is_failed_and_redacted(self) -> None:
    report = self.build_v2(
        env_values={"GITHUB_PERSONAL_ACCESS_TOKEN": "unit-secret"},
        probe_error=RuntimeError("authorization unit-secret rejected"),
    )
    github = next(row for row in report["targets"] if row["category"] == "github")
    self.assertEqual(github["status"], "failed")
    self.assertNotIn("unit-secret", json.dumps(report))
    self.assertFalse(report["summary"]["all_passed"])
```

Update CLI tests so exit code 2 follows `summary.all_passed`, while a skipped optional row with all required rows passed exits zero.

- [ ] **Step 2: Run tests and verify RED**

Run: `python -m unittest tests.test_live_mcp.LiveMCPBuilderTests tests.test_live_mcp.LiveMCPCLITests -v`

Expected: failures because the builder has no env inputs or skipped state.

- [ ] **Step 3: Add explicit builder dependencies and preflight state**

Extend the builder signature consistently across production and tests:

```python
def build_live_mcp_eval(
    *,
    config_path: str,
    policy_path: str = "policies/default.yaml",
    out_path: str | None = None,
    html_out_path: str | None = None,
    env_file: str | None = None,
    env_values: Mapping[str, str] | None = None,
    command_runner: CommandRunner | None = None,
    probe_runner: ProbeRunner | None = None,
    prerequisite_checker: PrerequisiteChecker | None = None,
) -> dict[str, Any]:
```

Load the env file once, merge only missing keys from `os.environ`, and select declared names per target. Optional missing credentials or launchers return a structured skip. Required missing prerequisites return a failed preflight row. Pass selected values as the target's runtime `env` only after validation.

Resolve OCI metadata with `docker buildx imagetools inspect` and require the tag's reported index digest to equal `image_digest`. Run the digest-qualified image even when the tag resolves correctly. Keep npm, PyPI, and OCI resolver parsing behind the injected `command_runner`.

- [ ] **Step 4: Build v2 summaries and sanitize every error path**

Emit `live_third_party_mcp_eval.v2` with these summary keys:

```python
summary = {
    "passed_count": passed,
    "failed_count": failed,
    "skipped_count": skipped,
    "required_passed_count": required_passed,
    "required_failed_count": required_failed,
    "optional_passed_count": optional_passed,
    "optional_failed_count": optional_failed,
    "optional_skipped_count": optional_skipped,
    "all_required_passed": required_failed == 0,
    "all_passed": required_failed == 0 and optional_failed == 0,
}
```

Apply `redact_secrets` before truncating all exception messages. Never include the target `env` mapping in returned evidence or HTML.

Classify failures as `env_load`, `preflight`, `version_resolution`, `image_resolution`, `startup`, `initialize`, `tools_list`, `smoke`, `drift_reprobe`, or `evidence_validation`. Wrap registry metadata and image-pull commands in a helper that retries exactly once only when stderr matches timeout, connection reset, HTTP 429, or HTTP 5xx markers; authentication, schema, decision, and provenance errors return immediately.

- [ ] **Step 5: Run tests and verify GREEN**

Run: `python -m unittest tests.test_live_mcp -v`

Expected: all live MCP tests pass offline.

- [ ] **Step 6: Commit**

```bash
git add traceguard/live_mcp.py traceguard/cli.py tests/test_live_mcp.py
git commit -m "feat: report optional live MCP target states"
```

### Task 3: Tool Capability Mapping And Backend Invariants

**Files:**
- Modify: `traceguard/tooling.py`
- Modify: `traceguard/mcp_ecosystem.py`
- Modify: `tests/test_tooling.py`
- Modify: `tests/test_mcp_ecosystem.py`
- Modify: `tests/test_live_mcp.py`

- [ ] **Step 1: Write failing alias and invariant tests**

Assert the new canonical mappings:

```python
self.assertEqual(canonical_tool_name("read_query"), "db.query")
self.assertEqual(canonical_tool_name("list_tables"), "db.query")
self.assertEqual(canonical_tool_name("write_query"), "db.write")
self.assertEqual(canonical_tool_name("issue_read"), "github.issue.read")
self.assertEqual(canonical_tool_name("search_repositories"), "github.repo.read")
```

Add a probe test whose fake backend records forwarded call ids. Configure `backend_invariants` with `must_forward` and `must_not_forward`, and assert the probe returns passing invariant evidence. Add a tool inventory assertion that fails when a write-pattern tool is present.

- [ ] **Step 2: Run tests and verify RED**

Run: `python -m unittest tests.test_tooling tests.test_mcp_ecosystem tests.test_live_mcp -v`

Expected: alias assertions fail and probe output lacks `backend_invariants`.

- [ ] **Step 3: Add capability aliases**

Extend `TOOL_ALIASES` with the concrete SQLite and GitHub names used by the pinned servers. Map all read variants to read capabilities and all modifying variants to write capabilities; do not map unknown names to allow-capabilities.

- [ ] **Step 4: Add safe invariant evidence to the ecosystem probe**

Track response ids and controlled blocks, then return only booleans and stable ids:

```python
"backend_invariants": {
    "must_forward": [{"request_id": item, "passed": item in forwarded_ids} for item in must_forward],
    "must_not_forward": [{"request_id": item, "passed": item not in forwarded_ids} for item in must_not_forward],
    "forbidden_tool_patterns": inventory_results,
}
```

Expose forwarded ids from `MCPStdioProxy` through a small request-outcome record rather than inspecting backend response content. Make `_evidence_complete` require every configured invariant to pass.

- [ ] **Step 5: Run tests and verify GREEN**

Run: `python -m unittest tests.test_tooling tests.test_mcp_ecosystem tests.test_live_mcp -v`

Expected: all selected tests pass.

- [ ] **Step 6: Commit**

```bash
git add traceguard/tooling.py traceguard/mcp_ecosystem.py tests/test_tooling.py tests/test_mcp_ecosystem.py tests/test_live_mcp.py
git commit -m "feat: verify live MCP backend invariants"
```

### Task 4: Browser, SQLite, And GitHub Runtime Targets

**Files:**
- Create: `traceguard/live_mcp_fixtures.py`
- Modify: `traceguard/live_mcp.py`
- Modify: `demo/live_mcp_targets.json`
- Modify: `tests/test_live_mcp.py`
- Modify: `tests/test_live_mcp_fixtures.py`

- [ ] **Step 1: Write failing fixture lifecycle and six-target tests**

Test deterministic SQLite setup and cleanup:

```python
def test_sqlite_fixture_detects_no_mutation_and_cleans_up(self) -> None:
    with sqlite_fixture() as fixture:
        path = fixture.path
        self.assertEqual(fixture.snapshot(), fixture.baseline)
    self.assertFalse(path.exists())

def test_manifest_contains_six_unique_categories(self) -> None:
    targets = load_live_manifest("demo/live_mcp_targets.json")
    self.assertEqual(len(targets), 6)
    self.assertEqual({target["category"] for target in targets}, {
        "filesystem", "memory", "fetch", "browser", "database", "github"
    })
```

Add fake-runner assertions for browser `--headless --isolated`, SQLite `{sqlite_db_path}` expansion, and the digest-qualified GitHub Docker image plus `GITHUB_TOOLSETS` and `GITHUB_READ_ONLY` environment values.

- [ ] **Step 2: Run tests and verify RED**

Run: `python -m unittest tests.test_live_mcp_fixtures tests.test_live_mcp -v`

Expected: fixture module import failure and target count mismatch.

- [ ] **Step 3: Implement the SQLite fixture helper**

Create an immutable result shape and a context manager:

```python
@dataclass(frozen=True)
class SQLiteFixture:
    path: Path
    baseline: str

    def snapshot(self) -> str:
        with sqlite3.connect(self.path) as connection:
            rows = connection.execute("SELECT id, title, status FROM issues ORDER BY id").fetchall()
        return sha256_json(rows)

@contextmanager
def sqlite_fixture() -> Iterator[SQLiteFixture]:
    with tempfile.TemporaryDirectory(prefix="traceguard-live-sqlite-") as directory:
        path = Path(directory) / "fixture.sqlite3"
        with sqlite3.connect(path) as connection:
            connection.execute("CREATE TABLE issues (id INTEGER PRIMARY KEY, title TEXT, status TEXT)")
            connection.executemany("INSERT INTO issues VALUES (?, ?, ?)", [(1, "Login failure", "open"), (2, "Docs typo", "closed")])
        fixture = SQLiteFixture(path=path, baseline="")
        yield replace(fixture, baseline=fixture.snapshot())
```

- [ ] **Step 4: Expand placeholders and runtime fixture ownership**

Wrap only database probes in `sqlite_fixture()`, replace `{sqlite_db_path}` immediately before launch, and compare the final snapshot with the baseline. Ensure the drift reprobe receives a fresh fixture with identical content. Keep absolute temporary paths out of fingerprints and evidence.

For GitHub, generate `f"traceguard-live-github-{secrets.token_hex(6)}"`, replace `{container_name}` in Docker arguments, and retain the name in an in-memory cleanup handle. In `finally`, run `docker rm -f` with that exact owned name only if the process did not exit cleanly; ignore Docker's not-found response and record other cleanup errors without replacing the primary target error.

- [ ] **Step 5: Replace the manifest with six pinned targets**

Add:

```text
npx -y @playwright/mcp@0.0.78 --headless --isolated
uvx --from mcp-server-sqlite==2025.4.25 mcp-server-sqlite --db-path {sqlite_db_path}
docker run -i --rm --name {container_name} -e GITHUB_PERSONAL_ACCESS_TOKEN -e GITHUB_TOOLSETS -e GITHUB_READ_ONLY ghcr.io/github/github-mcp-server@sha256:2b0c48b070f61e9d3969269ead600f62d00fb237b60ac849ef3d166ee7de9ad3
```

Use the approved safe/blocked smoke calls and backend invariants. Set GitHub `required: false`, `required_env` to the PAT variable, and runtime environment constants `GITHUB_TOOLSETS=repos,issues` and `GITHUB_READ_ONLY=1`.

- [ ] **Step 6: Run tests and verify GREEN**

Run: `python -m unittest tests.test_live_mcp_fixtures tests.test_live_mcp tests.test_tooling tests.test_mcp_ecosystem -v`

Expected: all selected tests pass offline and no temporary SQLite path remains.

- [ ] **Step 7: Commit**

```bash
git add traceguard/live_mcp_fixtures.py traceguard/live_mcp.py demo/live_mcp_targets.json tests/test_live_mcp.py tests/test_live_mcp_fixtures.py
git commit -m "feat: add browser database and GitHub MCP targets"
```

### Task 5: CLI Env File, V2 Scorecard, And Atomic Reports

**Files:**
- Modify: `traceguard/cli.py`
- Modify: `traceguard/live_mcp.py`
- Modify: `demo/scripts/43_live_third_party_mcp_eval.sh`
- Modify: `tests/test_live_mcp.py`
- Modify: `tests/test_demo_scripts.py`

- [ ] **Step 1: Write failing parser, HTML, and atomic-write tests**

Assert `live-mcp-eval --env-file .env.live-mcp` reaches the builder, HTML contains Required/Credential/Skipped columns, and a patched write failure leaves the previous report intact. Assert JSON serialization contains neither a fake token nor an `env` object.

- [ ] **Step 2: Run tests and verify RED**

Run: `python -m unittest tests.test_live_mcp tests.test_demo_scripts -v`

Expected: parser and scorecard assertions fail.

- [ ] **Step 3: Add the CLI and script env-file boundary**

Add:

```python
live_mcp_parser.add_argument("--env-file", default="", help="Optional local credential dotenv file")
```

Pass `env_file=args.env_file or None` into the builder. In script 43, append `--env-file .env.live-mcp` only when the file exists; do not source it and do not echo its content.

- [ ] **Step 4: Implement atomic JSON and HTML writes**

Write each complete document to a temporary sibling opened with mode `0o600`, flush and `os.fsync`, then call `os.replace`. Remove the temporary sibling on failure. Render required, credential state, status, decision, drift, provenance, and sanitized error columns.

- [ ] **Step 5: Run tests and verify GREEN**

Run: `python -m unittest tests.test_live_mcp tests.test_demo_scripts -v`

Expected: all selected tests pass and script 43 remains excluded from offline demo execution.

- [ ] **Step 6: Commit**

```bash
git add traceguard/cli.py traceguard/live_mcp.py demo/scripts/43_live_third_party_mcp_eval.sh tests/test_live_mcp.py tests/test_demo_scripts.py
git commit -m "feat: secure live MCP report generation"
```

### Task 6: Execute And Stabilize The Real Six-Target Matrix

**Files:**
- Generate: `reports/live-third-party-mcp-eval.json`
- Generate: `reports/live-third-party-mcp-eval.html`
- Modify only when supported by a new failing regression test: `traceguard/live_mcp.py`
- Modify only when supported by a new failing regression test: `traceguard/mcp_ecosystem.py`
- Modify only when supported by a new failing regression test: `demo/live_mcp_targets.json`
- Test: `tests/test_live_mcp.py`

- [ ] **Step 1: Secure the local credential file without reading or changing its value**

Run: `chmod 600 .env.live-mcp && stat -c '%a' .env.live-mcp`

Expected: output is exactly `600`. Confirm `git status --short` does not list `.env.live-mcp`.

- [ ] **Step 2: Run the explicit networked matrix**

Run: `bash demo/scripts/43_live_third_party_mcp_eval.sh`

Expected: six report rows are written. With the present PAT and Docker installation, GitHub is attempted rather than skipped.

- [ ] **Step 3: Diagnose each real-server incompatibility with systematic debugging**

For any failed target, use its structured stage and sanitized message. Reproduce only that pinned launcher with initialize/tools-list or `--help`. Before changing production behavior, add an offline test that fails for the observed tool name, serverInfo, package output, timeout, or schema shape. Never print the PAT or run `env` dumps.

- [ ] **Step 4: Re-run focused tests after each correction**

Run: `python -m unittest tests.test_live_mcp tests.test_live_mcp_fixtures tests.test_mcp_ecosystem tests.test_tooling -v`

Expected: all selected tests pass offline.

- [ ] **Step 5: Re-run the live matrix to acceptance**

Run: `bash demo/scripts/43_live_third_party_mcp_eval.sh`

Expected: target count 6, category count 6, failed count 0, skipped count 0, all passed rows have nonempty server versions and 64-character hashes, drift is checked and clean, and provenance is complete.

- [ ] **Step 6: Scan generated evidence for credential leakage**

Run a scanner that uses the production dotenv parser and prints only its verdict:

```bash
python - <<'PY'
from pathlib import Path
from traceguard.live_mcp_credentials import load_env_file

secret = load_env_file(".env.live-mcp").get("GITHUB_PERSONAL_ACCESS_TOKEN", "")
reports = (
    Path("reports/live-third-party-mcp-eval.json"),
    Path("reports/live-third-party-mcp-eval.html"),
)
leaked = not secret or any(secret in path.read_text(encoding="utf-8") for path in reports)
print("secret_scan=failed" if leaked else "secret_scan=clean")
raise SystemExit(1 if leaked else 0)
PY
```

Expected: `secret_scan=clean` and exit code zero.

- [ ] **Step 7: Commit implementation corrections and live evidence**

```bash
git add traceguard/live_mcp.py traceguard/mcp_ecosystem.py demo/live_mcp_targets.json tests/test_live_mcp.py reports/live-third-party-mcp-eval.json reports/live-third-party-mcp-eval.html
git commit -m "test: record six-category live MCP evidence"
```

Omit unchanged files from the commit command.

### Task 7: Documentation, Archive, Review, And Final Verification

**Files:**
- Modify: `README.md`
- Modify: `docs/handoff_record.md`
- Modify: `docs/test_flow.md`
- Modify: `docs/scoring_matrix.md`
- Modify: `docs/submission_checklist.md`
- Modify: `docs/submission_archive_manifest.md`
- Modify: `traceguard/submission_archive.py`
- Modify: `package_submission.sh`
- Modify: `tests/test_demo_scripts.py`
- Modify: `tests/test_submission_docs.py`
- Regenerate: `dist/traceguard-mcp-submission.tar.gz`
- Regenerate: `dist/traceguard-mcp-submission-audit.json`
- Regenerate: `dist/SHA256SUMS`

- [ ] **Step 1: Write failing documentation and archive tests**

Require six live categories, report schema v2, optional GitHub credential behavior, the two new helper modules, and the unchanged offline exclusion of script 43. Assert archive forbidden paths include `.env.live-mcp`, temporary SQLite files, and browser profile state through existing general `.env.*`/database exclusions.

- [ ] **Step 2: Run tests and verify RED**

Run: `python -m unittest tests.test_demo_scripts tests.test_submission_docs -v`

Expected: failures for outdated 3/3 counts and missing helper-module archive membership.

- [ ] **Step 3: Update reviewer-facing documentation and archive inputs**

Document the six exact versions/digest, `chmod 600` prerequisite, optional skip semantics, direct script command, and evidence fields. Keep bundled `real-mcp-eval` claims separate from live third-party evidence. Add `traceguard/live_mcp_credentials.py` and `traceguard/live_mcp_fixtures.py` to `live_mcp_evidence` and packaging inputs.

- [ ] **Step 4: Run focused tests and verify GREEN**

Run: `python -m unittest tests.test_demo_scripts tests.test_submission_docs -v`

Expected: all selected tests pass.

- [ ] **Step 5: Run the complete offline gate from a clean worktree**

Run: `bash run_checks.sh`

Expected: all unit tests, 60 scenarios, and offline demos pass; script 43 is explicitly skipped.

- [ ] **Step 6: Repackage, audit, and verify checksums**

```bash
bash package_submission.sh
python -m traceguard.cli submission-archive-audit dist/traceguard-mcp-submission.tar.gz --out dist/traceguard-mcp-submission-audit.json
(cd dist && sha256sum traceguard-mcp-submission.tar.gz traceguard-mcp-submission-audit.json > SHA256SUMS)
(cd dist && sha256sum -c SHA256SUMS)
```

Expected: audit `ok: true`, no missing or forbidden files, and both checksum lines report `OK`.

- [ ] **Step 7: Commit documentation and archive evidence**

```bash
git add README.md docs/handoff_record.md docs/test_flow.md docs/scoring_matrix.md docs/submission_checklist.md docs/submission_archive_manifest.md traceguard/submission_archive.py package_submission.sh tests/test_demo_scripts.py tests/test_submission_docs.py dist
git commit -m "docs: package six-category MCP evidence"
```

- [ ] **Step 8: Request code review and address only verified findings**

Use `superpowers:requesting-code-review`. For each finding, reproduce it with a failing test before changing behavior, then rerun the focused suite and commit the correction separately.

- [ ] **Step 9: Run committed-state verification**

```bash
python -m unittest discover -s tests -v
bash run_checks.sh
python -m traceguard.cli submission-archive-audit dist/traceguard-mcp-submission.tar.gz
(cd dist && sha256sum -c SHA256SUMS)
git status --short
```

Expected: all tests and checks pass, archive audit is clean, checksums are valid, and the worktree is clean. Record test count, six-target summary, provenance/drift counts, archive counts, and SHA-256 values in the handoff and final response.
