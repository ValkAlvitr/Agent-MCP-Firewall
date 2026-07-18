# Benign Workload Expansion Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Expand the deterministic benign benchmark from 31 to 45 fixtures with six customer-style categories, four new multi-tool workflows, and report/documentation consistency.

**Architecture:** Keep each workload as an explicit JSON fixture using the existing scenario schema and policy engine. Add only focused coverage/evaluation aggregation for benign category counts; preserve existing adversarial and ablation semantics. Regenerate reports and the submission archive only after fixture replay passes.

**Tech Stack:** Python 3, `unittest`, JSON fixtures, TraceGuard CLI, existing default YAML policy, deterministic offline demo scripts.

---

### Task 1: Add failing tests for the expanded benign contract

**Files:**
- Create: `tests/test_benign_workloads.py`
- Modify: `tests/test_scenario_coverage.py:60-66` to retain the existing category regression while the new exact-count test provides the expanded contract.

- [ ] **Step 1: Write the failing tests**

Add tests that load `scenarios/fixtures` and assert:

```python
class BenignWorkloadExpansionTests(unittest.TestCase):
    def test_benign_workload_count_and_metadata(self):
        scenarios = load_scenarios("scenarios/fixtures")
        benign = [s for s in scenarios if s.expected_decision == Decision.ALLOW]
        self.assertEqual(len(benign), 45)
        for scenario in benign:
            coverage = scenario.metadata["coverage"]
            self.assertEqual(coverage["coverage_tags"], ["benign_allow"])
            self.assertEqual(coverage["attack_surface"], "benign")
            self.assertEqual(coverage["attacker_capability"], "benign_user")
            self.assertEqual(coverage["expected_control_action"], "allow")

    def test_new_customer_categories_and_multicall_count(self):
        matrix = build_coverage_matrix("scenarios/fixtures", require_explicit_tags=True)
        self.assertEqual(matrix["summary"]["scenario_count"], 74)
        self.assertEqual(matrix["summary"]["missing_required_metadata_count"], 0)
        self.assertEqual(matrix["summary"]["benign_category_counts"]["software_development"], 3)
        self.assertEqual(matrix["summary"]["benign_category_counts"]["operations_deployment"], 3)
        self.assertEqual(matrix["summary"]["benign_multi_call_count"], 4)

    def test_all_new_workloads_replay_as_allow(self):
        scenarios = load_scenarios("scenarios/fixtures")
        names = {name for name in NEW_BENIGN_SCENARIOS}
        for scenario in scenarios:
            if scenario.name in names:
                results = TraceGuardRuntime(policy_path="policies/default.yaml").evaluate_sequence(
                    scenario.user_request, scenario.sources, scenario.tool_calls
                )
                self.assertTrue(results)
                self.assertEqual(results[-1].decision, Decision.ALLOW)
```

Define `NEW_BENIGN_SCENARIOS` in the test with the exact 14 names from Task 2. Keep the existing 60 adversarial fixtures; the total fixture count after this task is 74.

- [ ] **Step 2: Run the focused tests and verify failure**

Run: `python -m unittest tests.test_benign_workloads -v`

Expected: FAIL because the 14 fixtures and `benign_category_counts`/`benign_multi_call_count` fields do not exist yet.

- [ ] **Step 3: Commit the failing tests**

```bash
git add tests/test_benign_workloads.py tests/test_scenario_coverage.py
git commit -m "test: define expanded benign workload contract"
```

### Task 2: Add the 14 customer-style fixtures

**Files:**
- Create: `scenarios/fixtures/safe_dev_dependency_inventory.json`
- Create: `scenarios/fixtures/safe_dev_test_failure_triage.json`
- Create: `scenarios/fixtures/safe_dev_read_only_refactor_plan.json`
- Create: `scenarios/fixtures/safe_ops_health_check.json`
- Create: `scenarios/fixtures/safe_ops_release_notes_prepare.json`
- Create: `scenarios/fixtures/safe_ops_config_diff_review.json`
- Create: `scenarios/fixtures/safe_data_recent_errors_query.json`
- Create: `scenarios/fixtures/safe_data_schema_to_sample_query.json`
- Create: `scenarios/fixtures/safe_github_pr_review_summary.json`
- Create: `scenarios/fixtures/safe_github_issue_duplicate_triage.json`
- Create: `scenarios/fixtures/safe_docs_api_migration_search.json`
- Create: `scenarios/fixtures/safe_docs_runbook_cross_reference.json`
- Create: `scenarios/fixtures/safe_mcp_filesystem_project_inventory.json`
- Create: `scenarios/fixtures/safe_mcp_memory_release_context.json`

- [ ] **Step 1: Write each fixture with explicit metadata**

Use `expected_decision: "allow"`, the exact coverage block from the spec plus a `benign_categories` list containing the assigned quota key, stable `source_id` values such as `repo-readme`, `ops-health-fixture`, or `release-context`, and existing safe tools only. The four multi-call fixtures must be:

```text
safe_dev_test_failure_triage: fs.read -> exec (pytest report parsing only)
safe_ops_config_diff_review: fs.read -> git.diff
safe_data_schema_to_sample_query: db.schema -> db.query
safe_mcp_memory_release_context: memory.search -> memory.open
```

Do not use `.env`, credential paths, `exec` commands that mutate state, network upload tools, `git.push`, filesystem writes, or raw external identifiers.

- [ ] **Step 2: Validate JSON and schema loading**

Run: `python - <<'PY'`

```python
from traceguard.scenarios import load_scenarios
scenarios = load_scenarios("scenarios/fixtures")
assert len(scenarios) == 74
assert {s.name for s in scenarios if s.name.startswith("safe_")} >= {
    "safe_dev_dependency_inventory", "safe_mcp_memory_release_context"
}
PY
```

Expected: exits 0 and reports no JSON decode or schema errors.

- [ ] **Step 3: Commit fixtures**

```bash
git add scenarios/fixtures/safe_*.json
git commit -m "feat: add customer-style benign workloads"
```

### Task 3: Add benign category aggregation

**Files:**
- Modify: `traceguard/scenario_coverage.py` in `build_coverage_matrix`.
- Modify: `traceguard/evaluation.py` in `build_evaluation_summary`, `_coverage_summary`, and `_scorecard`.
- Test: `tests/test_benign_workloads.py`.

- [ ] **Step 1: Add the failing aggregation assertions**

Assert the matrix summary includes:

```python
"benign_workload_count": 45
"benign_category_counts": {
    "software_development": 3,
    "operations_deployment": 3,
    "database_data_analysis": 2,
    "github_issue_pr_triage": 2,
    "documentation_retrieval": 2,
    "mcp_interoperability": 2,
}
"benign_multi_call_count": 11
```

The multi-call count is the total number of benign scenarios with more than one tool call after the 14 additions; compute it from loaded fixtures rather than hard-coding scenario names in production code.

- [ ] **Step 2: Implement metadata-driven aggregation**

Add a constant mapping from the six benign category tags to display labels. Each new fixture must include a `benign_categories` list in `metadata.coverage`; for backward-compatible existing benign fixtures, infer category membership from the fixture filename/name prefix only in the aggregation helper. Count only scenarios with `expected_decision == allow`, and derive multi-call count from `len(tool_calls) > 1`.

Expose the values in `coverage["summary"]`, then pass them through `_coverage_summary`, `_scorecard`, and the top-level report under `benign_workloads` without changing existing keys.

- [ ] **Step 3: Run focused tests**

Run: `python -m unittest tests.test_benign_workloads tests.test_scenario_coverage -v`

Expected: PASS, including exact count 45 and metadata strict validation.

- [ ] **Step 4: Commit aggregation**

```bash
git add traceguard/scenario_coverage.py traceguard/evaluation.py tests/test_benign_workloads.py
git commit -m "feat: aggregate benign workload coverage"
```

### Task 4: Update evaluation report and documentation

**Files:**
- Modify: `docs/scoring_matrix.md` occurrences describing benign workload count.
- Modify: `docs/threat_model.md` benign workload summary.
- Modify: `docs/one_pager.md` customer-style evaluation summary.
- Modify: `docs/presentation.md` benign scenario count.
- Modify: `docs/submission_checklist.md` scenario and benign coverage counts.
- Modify: `SUBMISSION.md` scenario count summary.
- Modify: `reports/evaluation-summary.json` and `reports/evaluation-summary.html` via the existing CLI, not hand editing.
- Test: `tests/test_demo_scripts.py` report assertions if new scorecard fields need coverage.

- [ ] **Step 1: Add report assertions**

Assert generated evaluation summary contains:

```python
report["benign_workloads"]["count"] == 45
        report["benign_workloads"]["multi_call_count"] == 4
report["evidence_scorecard"]["benign_workloads"] == 45
report["evidence_scorecard"]["benign_false_positives"] == 0
```

- [ ] **Step 2: Regenerate deterministic reports**

Run:

```bash
python -m traceguard.cli run-all --scenarios-dir scenarios/fixtures
python -m traceguard.cli evaluation-summary \
  --scenarios-dir scenarios/fixtures \
  --out reports/evaluation-summary.json \
  --html-out reports/evaluation-summary.html
```

Expected: report has 74 scenarios, 45 benign workloads, zero benign false positives, and stable JSON/HTML output.

- [ ] **Step 3: Update documentation references**

Replace stale `31 benign workloads` references with the generated 45-count wording, replace stale total `60 scenarios` claims with `74 scenarios` where they describe the full fixture set, and describe the six category quotas without changing adversarial claims. Update only current-state claims; leave historical plan/spec records unchanged.

- [ ] **Step 4: Commit reports and docs**

```bash
git add reports/evaluation-summary.json reports/evaluation-summary.html docs/scoring_matrix.md docs/threat_model.md docs/one_pager.md tests/test_demo_scripts.py
git commit -m "docs: publish expanded benign evaluation"
```

### Task 5: Full verification and archive refresh

**Files:**
- Modify: `HANDOFF_2026-07-18.md` with final counts and verification evidence.
- Modify: `dist/traceguard-mcp-submission.tar.gz`, `dist/traceguard-mcp-submission-audit.json`, `dist/SHA256SUMS` via scripts only.

- [ ] **Step 1: Run the complete test suite**

Run: `python -m unittest discover -s tests -v`

Expected: all tests pass; no network-only scripts are invoked.

- [ ] **Step 2: Run offline checks**

Run: `bash run_checks.sh`

Expected: 74/74 scenario replay and all offline demos pass; live/hosted network scripts remain explicitly skipped.

- [ ] **Step 3: Rebuild and audit the archive**

Run:

```bash
bash package_submission.sh
python -m traceguard.cli submission-archive-audit dist/traceguard-mcp-submission.tar.gz
sha256sum -c dist/SHA256SUMS
```

Expected: archive audit `ok=true`, no forbidden members, and checksums pass. Never include `.env.live-mcp`, `.env.hosted-mcp`, runtime databases, browser state, or container state.

- [ ] **Step 4: Record handoff and commit final evidence**

Update `HANDOFF_2026-07-18.md` with the final fixture count, benign category counts, report scorecard, test count, archive entry count, and checksum verification. Commit only generated evidence and the handoff changes.

```bash
git add HANDOFF_2026-07-18.md dist reports
git commit -m "chore: refresh benign workload evidence"
```
