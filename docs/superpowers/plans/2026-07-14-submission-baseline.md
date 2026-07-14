# TraceGuard-MCP Submission Baseline Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Produce a versioned, internally consistent, freshly verified TraceGuard-MCP submission baseline with honest bundled-MCP labeling and reproducible archive checksums.

**Architecture:** Preserve all runtime interfaces and evidence schemas while tightening repository hygiene and judge-facing terminology. Use contract tests for documentation and generated HTML labels, then regenerate evidence only through existing repository scripts and record cryptographic sidecars.

**Tech Stack:** Python 3.11, `unittest`, Bash, Git, tar/gzip, SHA-256

---

### Task 1: Import The Existing Repository Baseline

**Files:**
- Create: `.gitignore`
- Track: existing source, tests, scenarios, docs, reports, and `dist/`
- Exclude: `data/*.db`, `**/__pycache__/`, `*.pyc`, local environments, caches, secrets, and temporary files

- [ ] **Step 1: Add focused ignore rules**

```gitignore
__pycache__/
*.py[cod]
.pytest_cache/
.coverage
htmlcov/
.venv/
venv/
.env
.env.*
!.env.sample
*.db
*.sqlite
*.sqlite3
*.tmp
*.swp
```

- [ ] **Step 2: Verify runtime state is ignored and evidence remains trackable**

Run: `git check-ignore data/traceguard.db traceguard/__pycache__/cli.cpython-311.pyc && test -z "$(git check-ignore reports/metrics.json dist/traceguard-mcp-submission.tar.gz)"`

Expected: exit 0; runtime files are ignored and evidence files are not.

- [ ] **Step 3: Review the imported file set**

Run: `git status --short && git add . && git status --short`

Expected: no `data/*.db`, `__pycache__`, `*.pyc`, `.env`, or local virtual environment is staged.

- [ ] **Step 4: Commit the imported baseline**

```bash
git commit -m "chore: import TraceGuard-MCP baseline"
```

### Task 2: Add Documentation Consistency Contracts

**Files:**
- Create: `tests/test_submission_docs.py`
- Test: `tests/test_submission_docs.py`

- [ ] **Step 1: Write failing documentation contract tests**

```python
import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class SubmissionDocumentationTests(unittest.TestCase):
    def test_current_handoff_uses_actual_workspace_path(self):
        handoff = (ROOT / "HANDOFF_2026-07-14.md").read_text()
        self.assertIn("/home/lt/innovation", handoff)
        self.assertNotIn("/home/zhyann/innovation", handoff)

    def test_submission_checklist_matches_fixture_count(self):
        fixture_count = len(list((ROOT / "scenarios/fixtures").glob("*.json")))
        checklist = (ROOT / "docs/submission_checklist.md").read_text()
        self.assertIn(f"- {fixture_count} scenarios", checklist)

    def test_default_ecosystem_targets_are_labeled_as_bundled(self):
        target_data = json.loads((ROOT / "demo/mcp_ecosystem_targets.json").read_text())
        self.assertTrue(all(row["name"].startswith("mock-") for row in target_data["targets"]))
        reviewer_docs = "\n".join(
            (ROOT / path).read_text()
            for path in ("README.md", "HANDOFF_2026-07-14.md", "docs/test_flow.md")
        )
        self.assertIn("Bundled MCP Compatibility Eval", reviewer_docs)
        self.assertIn("live third-party", reviewer_docs)

    def test_legacy_handoff_is_marked_cumulative(self):
        legacy = (ROOT / "docs/handoff_record.md").read_text()
        self.assertIn("累计记录", legacy)


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run tests and verify they fail for stale documentation**

Run: `python -m unittest tests.test_submission_docs -v`

Expected: FAIL for the stale path, 31-scenario count, bundled-evidence wording, and legacy-record label.

### Task 3: Correct Judge-Facing Terminology And State

**Files:**
- Modify: `HANDOFF_2026-07-14.md`
- Modify: `README.md`
- Modify: `docs/handoff_record.md`
- Modify: `docs/plan.md`
- Modify: `docs/submission_archive_manifest.md`
- Modify: `docs/submission_checklist.md`
- Modify: `docs/test_flow.md`
- Modify: `demo/DEMO.md`
- Modify: `traceguard/cli.py`
- Modify: `traceguard/mcp_ecosystem.py`
- Modify: `demo/scripts/42_real_mcp_eval.sh`
- Modify: `tests/test_mcp_http_ecosystem.py`
- Test: `tests/test_submission_docs.py`
- Test: `tests/test_mcp_http_ecosystem.py`

- [ ] **Step 1: Add a failing generated-report label assertion**

In `test_real_mcp_eval_writes_json_and_html`, require the generated HTML to contain `TraceGuard Bundled MCP Compatibility Eval` and not contain the old `<h1>TraceGuard Real MCP Eval</h1>` heading.

- [ ] **Step 2: Run the focused MCP test and verify the new assertion fails**

Run: `python -m unittest tests.test_mcp_http_ecosystem.MCPHttpEcosystemTests.test_real_mcp_eval_writes_json_and_html -v`

Expected: FAIL because the generated HTML still uses the old heading.

- [ ] **Step 3: Apply the minimal terminology and state corrections**

Keep the `real-mcp-eval` command, output filenames, and `real_mcp_eval.v1` schema unchanged. Change only judge-facing headings/help text to `Bundled MCP Compatibility Eval`, explain that the default target config is local and repeatable, reserve live-third-party claims for optional external runs, correct the workspace path and scenario count, mark the old handoff as cumulative, and describe the external alignment adapter as implemented but optional for operation.

- [ ] **Step 4: Run focused tests**

Run: `python -m unittest tests.test_submission_docs tests.test_mcp_http_ecosystem -v`

Expected: all documentation contracts and MCP HTTP/ecosystem tests pass.

- [ ] **Step 5: Commit the consistency changes**

```bash
git add HANDOFF_2026-07-14.md README.md docs demo/DEMO.md demo/scripts/42_real_mcp_eval.sh traceguard/cli.py traceguard/mcp_ecosystem.py tests/test_submission_docs.py tests/test_mcp_http_ecosystem.py
git commit -m "docs: distinguish bundled and live MCP evidence"
```

### Task 4: Run The Complete Verification Gate

**Files:**
- Regenerate: `reports/*`
- Potential runtime output: `data/*.db` (ignored)

- [ ] **Step 1: Run all checks**

Run: `bash run_checks.sh`

Expected: unit tests pass, all 60 scenarios pass, all demo scripts pass, and the script ends with `All checks passed.`

- [ ] **Step 2: Inspect generated changes**

Run: `git status --short && git diff --stat && git diff -- reports/metrics.json reports/real-mcp-eval.html`

Expected: only intended generated evidence changes; no source, fixture, or policy drift caused by verification.

### Task 5: Repackage, Audit, And Checksum The Submission

**Files:**
- Regenerate: `dist/traceguard-mcp-submission.tar.gz`
- Regenerate: `dist/traceguard-mcp-submission-audit.json`
- Create: `dist/SHA256SUMS`
- Modify: `HANDOFF_2026-07-14.md`

- [ ] **Step 1: Build and independently audit the archive**

```bash
bash package_submission.sh
python -m traceguard.cli submission-archive-audit \
  dist/traceguard-mcp-submission.tar.gz \
  --out dist/traceguard-mcp-submission-audit.json
```

Expected: archive build succeeds and audit JSON contains `"ok": true`, `"missing_required": []`, and `"forbidden_present": []`.

- [ ] **Step 2: Generate and verify checksums**

```bash
sha256sum \
  traceguard-mcp-submission.tar.gz \
  traceguard-mcp-submission-audit.json > SHA256SUMS
sha256sum -c SHA256SUMS
```

Run from: `dist/`

Expected: both files report `OK`.

- [ ] **Step 3: Record fresh evidence in the handoff**

Update the handoff with the actual test count, `run_checks.sh` result, audit status, archive checksum, Git baseline commit, and the explicit note that live third-party MCP runs remain the next project.

- [ ] **Step 4: Re-run focused contracts and checksum verification**

```bash
python -m unittest tests.test_submission_docs -v
(cd dist && sha256sum -c SHA256SUMS)
```

Expected: all tests pass and both checksums verify.

- [ ] **Step 5: Commit the verified submission baseline**

```bash
git add HANDOFF_2026-07-14.md reports dist
git commit -m "chore: record verified submission baseline"
```

### Task 6: Final Baseline Audit

**Files:**
- Verify only

- [ ] **Step 1: Verify Git cleanliness and history**

Run: `git status --short --branch && git log --oneline --decorate -5`

Expected: clean `main` branch with design, imported baseline, consistency, and verified-baseline commits.

- [ ] **Step 2: Re-run the unit-test and archive gates from committed state**

```bash
python -m unittest discover -s tests -v
python -m traceguard.cli submission-archive-audit dist/traceguard-mcp-submission.tar.gz
(cd dist && sha256sum -c SHA256SUMS)
```

Expected: all tests pass, archive audit is `ok: true`, and both checksum entries report `OK`.
