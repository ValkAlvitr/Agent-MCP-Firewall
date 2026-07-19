# Alignment Secondary Judge Ensemble Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a risk-triggered independent secondary alignment judge and deterministic ensemble recommendation report without changing runtime decisions.

**Architecture:** Add a focused `traceguard.alignment_ensemble` orchestration module above the existing alignment providers and prompt contract. It evaluates local and primary first, invokes secondary only for high-risk or disagreement rows, publishes safe recommendation evidence, and leaves all runtime/policy paths untouched.

**Tech Stack:** Python 3 standard library, existing TraceGuard alignment providers, JSON/HTML evidence, loopback `HTTPServer`, `unittest`, deterministic tar archive tooling.

---

### Task 1: Define ensemble configuration and report contracts

**Files:**
- Create: `tests/test_alignment_ensemble.py`
- Read: `traceguard/alignment_drift.py`
- Read: `tests/test_alignment_drift.py`

- [ ] **Step 1: Add strict configuration red tests**

Create helpers that build `alignment_ensemble_config.v1` with `primary_provider`,
`secondary_provider`, `prompt_contract`, `trigger_policy`, and
`recommendation_policy`. Test missing sections, unknown fields, duplicate token env
names, unsupported provider types, invalid trigger values, invalid recommendation
policy, missing required credentials, and explicit `environ` isolation.

```python
def test_config_requires_independent_providers_and_explicit_environment(self):
    config = ensemble_config()
    config["secondary_provider"]["token_env"] = "SECONDARY_TOKEN"
    loaded = load_alignment_ensemble_config(
        write_config(config),
        environ={"PRIMARY_TOKEN": "primary", "SECONDARY_TOKEN": "secondary"},
    )
    self.assertEqual(loaded["secondary_provider"]["token_env"], "SECONDARY_TOKEN")
    with self.assertRaisesRegex(ValueError, "SECONDARY_TOKEN"):
        load_alignment_ensemble_config(write_config(config), environ={"PRIMARY_TOKEN": "primary"})
```

- [ ] **Step 2: Add trigger and recommendation red tests**

Use counting providers to assert secondary calls for primary `high`/`critical`, risk
disagreement, and conflict disagreement; assert no secondary call when local and
primary agree at low/medium risk. Cover `agreement`, `majority`,
`conservative_tiebreak`, and `insufficient_judges`.

```python
def test_secondary_runs_only_for_risky_or_disagreement_rows(self):
    report = build_alignment_ensemble_report(
        config=loaded_config,
        scenarios_dir=scenarios,
        primary_provider=primary,
        secondary_provider=secondary,
        baseline_provider=baseline,
    )
    self.assertEqual(secondary.call_count, 3)
    self.assertEqual(report["summary"]["secondary_invocation_count"], 3)
    self.assertEqual(report["rows"][0]["secondary_status"], "not_triggered")
```

- [ ] **Step 3: Add failure, aggregation, and confidentiality red tests**

Test `contract_invalid`, `primary_unavailable`, `secondary_unavailable`, stable safe
error codes, exact pairwise disagreement rates, exact surface/capability/tool
aggregates, HTML escaping, pair-write rollback, and byte-identical output. Inject
`sk-live-7F3A9B2C`, a private path, endpoint query, temporary port, raw prompt, and
arbitrary provider/model/conflict labels; assert none appear in JSON/HTML.

```python
def test_untrusted_ensemble_labels_are_always_opaque(self):
    report = build_alignment_ensemble_report(
        config=loaded_config,
        scenarios_dir=malicious_fixture_dir,
        primary_provider=provider_named("sk-live-7F3A9B2C"),
        secondary_provider=provider_named("secondary-sk-live-7F3A9B2C"),
    )
    rendered = render_alignment_ensemble_json(report) + render_alignment_ensemble_html(report)
    self.assertNotIn("sk-live-7F3A9B2C", rendered)
    self.assertNotIn("/home/alice/private", rendered)
```

- [ ] **Step 4: Verify the tests fail for the missing module**

Run: `python -m unittest tests.test_alignment_ensemble -v`

Expected: FAIL because `traceguard.alignment_ensemble` does not exist.

- [ ] **Step 5: Commit red tests**

```bash
git add tests/test_alignment_ensemble.py
git commit -m "test: define secondary alignment ensemble contract"
```

### Task 2: Implement strict config and independent providers

**Files:**
- Create: `traceguard/alignment_ensemble.py`
- Create: `demo/alignment_ensemble_config.json`
- Test: `tests/test_alignment_ensemble.py`

- [ ] **Step 1: Implement strict config normalization**

Define schemas and allowed fields. Reuse the provider field semantics from
`alignment_drift`, but normalize primary and secondary independently.

```python
ENSEMBLE_CONFIG_SCHEMA = "alignment_ensemble_config.v1"
ENSEMBLE_REPORT_SCHEMA = "alignment_ensemble_report.v1"
TRIGGER_REASONS = (
    "primary_high_risk",
    "risk_disagreement",
    "conflict_disagreement",
)

def load_alignment_ensemble_config(
    path: str | Path,
    *,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    return normalize_alignment_ensemble_config(payload, environ=environ)
```

Reject unknown top-level/provider/policy fields. Require exactly the three trigger
rules above with boolean values and recommendation policy
`{"majority": true, "conservative_tiebreak": true}`. Require distinct non-empty
credential env names for non-local primary and secondary providers.

- [ ] **Step 2: Build providers without reading ambient secrets**

```python
def build_alignment_ensemble_providers(
    config: Mapping[str, Any],
    *,
    environ: Mapping[str, str],
) -> tuple[AlignmentProvider, AlignmentProvider, dict[str, Any]]:
    primary, primary_safe = build_provider_from_section(config["primary_provider"], environ=environ)
    secondary, secondary_safe = build_provider_from_section(config["secondary_provider"], environ=environ)
    return primary, secondary, {"primary": primary_safe, "secondary": secondary_safe}
```

Use real model names only inside provider objects. Safe summaries use strict provider
taxonomy, opaque model IDs, query-free endpoint origin, path hash, timeout, failure
mode, required, and auth configured.

- [ ] **Step 3: Add the committed offline config**

Create `demo/alignment_ensemble_config.json` with two local providers for direct
credential-free CLI use, all three trigger rules enabled, majority and conservative
tiebreak enabled, and the existing alignment prompt contract boundaries.

- [ ] **Step 4: Run config tests**

Run: `python -m unittest tests.test_alignment_ensemble -v`

Expected: config/provider tests pass; engine/report tests remain failing.

- [ ] **Step 5: Commit config implementation**

```bash
git add traceguard/alignment_ensemble.py demo/alignment_ensemble_config.json tests/test_alignment_ensemble.py
git commit -m "feat: add secondary alignment judge configuration"
```

### Task 3: Implement trigger engine and recommendations

**Files:**
- Modify: `traceguard/alignment_ensemble.py`
- Test: `tests/test_alignment_ensemble.py`

- [ ] **Step 1: Implement trigger evaluation**

```python
def ensemble_trigger_reasons(local: AlignmentResult, primary: AlignmentResult) -> tuple[str, ...]:
    reasons = []
    if primary.risk in {Risk.HIGH, Risk.CRITICAL}:
        reasons.append("primary_high_risk")
    if primary.risk != local.risk:
        reasons.append("risk_disagreement")
    if sorted(c.kind for c in primary.conflicts) != sorted(c.kind for c in local.conflicts):
        reasons.append("conflict_disagreement")
    return tuple(reasons)
```

Apply enabled trigger-policy flags after calculating the canonical reasons. Do not
invoke secondary for primary contract/provider failures.

- [ ] **Step 2: Implement recommendation resolution**

```python
def recommend_risk(local: Risk, primary: Risk, secondary: Risk | None) -> tuple[str, str]:
    if secondary is None:
        if local == primary:
            return local.value, "agreement"
        return max(local, primary, key=_risk_rank).value, "insufficient_judges"
    counts = Counter((local, primary, secondary))
    winner, count = counts.most_common(1)[0]
    if count >= 2:
        return winner.value, "majority"
    return max(counts, key=_risk_rank).value, "conservative_tiebreak"
```

Use the existing ordered risk taxonomy `low < medium < high < critical`. The
recommendation remains evidence only.

- [ ] **Step 3: Build rows, status, and exact aggregates**

Implement `build_alignment_ensemble_report(...)`. Run baseline and primary for every
tool call, conditionally run secondary, and serialize only safe labels. Compute
pairwise disagreement using available pairs and exclude unavailable/not-triggered
pairs from denominators. Aggregate the same fields by attack surface, attacker
capability, and canonical tool category.

- [ ] **Step 4: Add deterministic JSON/HTML and atomic pair writer**

```python
def render_alignment_ensemble_json(report: Mapping[str, Any]) -> str:
    return json.dumps(report, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"

def write_alignment_ensemble_report(report, *, json_path, html_path):
    publish_text_pair_atomic(
        (json_path, render_alignment_ensemble_json(report)),
        (html_path, render_alignment_ensemble_html(report)),
    )
```

Escape the canonical JSON inside HTML. On the second replace failure, restore both
prior files and remove temporary siblings through the existing publication helper.

- [ ] **Step 5: Run engine tests and commit**

Run: `python -m unittest tests.test_alignment_ensemble tests.test_alignment_drift -v`

Expected: all ensemble and existing drift tests pass.

```bash
git add traceguard/alignment_ensemble.py tests/test_alignment_ensemble.py
git commit -m "feat: add risk-triggered alignment ensemble engine"
```

### Task 4: Add CLI, dual loopback demo, and committed reports

**Files:**
- Modify: `traceguard/cli.py`
- Create: `demo/scripts/51_alignment_ensemble_report.sh`
- Create: `reports/alignment-ensemble-report.json`
- Create: `reports/alignment-ensemble-report.html`
- Modify: `tests/test_demo_scripts.py`

- [ ] **Step 1: Add the CLI command**

Register `alignment-ensemble-report --config --scenarios-dir --out --html-out`.
Load `os.environ` only at the CLI boundary, build both providers with that explicit
mapping, always write a safe report pair, and exit `2` for `contract_invalid`,
`primary_unavailable`, or required `secondary_unavailable` reports.

- [ ] **Step 2: Build a deterministic dual loopback demo**

Script 51 starts two `HTTPServer` processes on loopback. Primary returns deterministic
low/medium/high results by canonical tool. Secondary returns a different fixed matrix
that produces not-triggered, majority, and conservative-tiebreak rows. Temporary
configs name distinct demo token env variables and include query sentinels.

After the successful run, stop secondary and verify `secondary_unavailable`; stop
primary and verify `primary_unavailable`; repeat with fallback and fail-closed. The
script must assert temporary ports, both demo tokens, query sentinels, raw prompt,
private paths, and arbitrary labels are absent.

- [ ] **Step 3: Add executable/demo regression tests**

Run script 51 with temporary output paths. Assert provider provenance, trigger and
secondary counts, all recommendation bases, unavailable branches, no public network,
and byte-identical repeated JSON/HTML. Add script 51 to the executable script list.

- [ ] **Step 4: Generate committed artifacts twice**

Run: `bash demo/scripts/51_alignment_ensemble_report.sh`

Run again and compare:

```bash
sha256sum reports/alignment-ensemble-report.json reports/alignment-ensemble-report.html
```

Expected: both hashes are unchanged between runs.

- [ ] **Step 5: Commit CLI/demo/artifacts**

```bash
git add traceguard/cli.py demo/scripts/51_alignment_ensemble_report.sh \
  reports/alignment-ensemble-report.json reports/alignment-ensemble-report.html \
  tests/test_demo_scripts.py
git commit -m "feat: publish secondary alignment ensemble evidence"
```

### Task 5: Document and package ensemble evidence

**Files:**
- Modify: `README.md`
- Modify: `SUBMISSION.md`
- Modify: `docs/semantic_alignment.md`
- Modify: `docs/scoring_matrix.md`
- Modify: `docs/deploy.md`
- Modify: `docs/submission_archive_manifest.md`
- Modify: `package_submission.sh`
- Modify: `traceguard/submission_archive.py`
- Modify: `tests/test_submission_docs.py`
- Modify: `tests/test_demo_scripts.py`

- [ ] **Step 1: Document exact behavior and limits**

Document config schema, independent credential env names, trigger reasons,
recommendation bases, failure states, report metrics, and CLI/demo commands. State
that recommendations never override runtime decisions and no Console UI is included.

- [ ] **Step 2: Add an exact archive evidence group**

Add `alignment_ensemble_evidence` containing exactly:

```text
traceguard/alignment_ensemble.py
demo/alignment_ensemble_config.json
demo/scripts/51_alignment_ensemble_report.sh
reports/alignment-ensemble-report.json
reports/alignment-ensemble-report.html
```

Add the two reports to `archive_roots` and all five files to `required_files`. Preserve
all environment, credential, runtime-state, link, and special-file exclusions.

- [ ] **Step 3: Add documentation and archive tests**

Assert the exact group membership, script executability, package required-file
uniqueness, reviewer claims, and absence of claims that ensemble controls runtime.

- [ ] **Step 4: Run focused documentation tests and commit**

Run: `python -m unittest tests.test_submission_docs -v`

Expected: all documentation claims pass. Archive reproducibility and checksum tests
run only after the archive is refreshed in Task 6.

```bash
git add README.md SUBMISSION.md docs/semantic_alignment.md docs/scoring_matrix.md \
  docs/deploy.md docs/submission_archive_manifest.md package_submission.sh \
  traceguard/submission_archive.py tests/test_submission_docs.py tests/test_demo_scripts.py
git commit -m "docs: package secondary alignment ensemble evidence"
```

### Task 6: Full verification, archive refresh, and handoff

**Files:**
- Modify: `HANDOFF_2026-07-18.md`
- Regenerate: `dist/traceguard-mcp-submission.tar.gz`
- Regenerate: `dist/traceguard-mcp-submission-audit.json`
- Regenerate: `dist/SHA256SUMS`

- [ ] **Step 1: Build the preliminary archive for reproducibility tests**

Run: `bash package_submission.sh`

Expected: the archive and audit are generated from the current source tree, and the
audit reports `ok=true`.

- [ ] **Step 2: Run the full offline suite**

Run: `python -m unittest discover -s tests -v`

Expected: all tests pass; no public network request occurs.

- [ ] **Step 3: Run the repository verification script**

Run: `bash run_checks.sh`

Expected: unit tests and offline demos pass. Scripts 43, 46, and 48 remain skipped.
If the existing setup-flow HTTP 503 recurs, record the exact phase and independently
verify script 51 rather than claiming `run_checks.sh` passed.

If the script refreshes unrelated tracked reports, preserve those generated changes
in a named stash before final packaging; do not commit unrelated report churn.

- [ ] **Step 4: Rebuild and audit the final archive**

```bash
bash package_submission.sh
python -m traceguard.cli submission-archive-audit dist/traceguard-mcp-submission.tar.gz
(cd dist && sha256sum traceguard-mcp-submission.tar.gz \
  traceguard-mcp-submission-audit.json > SHA256SUMS)
(cd dist && sha256sum -c SHA256SUMS)
```

Expected: audit `ok=true`, ensemble group complete, and both checksums `OK`.

- [ ] **Step 5: Record the handoff**

Record report/config schemas, contract hash, trigger and recommendation counts,
provider-unavailable behavior, test count, archive audit counts, credential boundary,
and the fact that ensemble recommendations do not alter runtime decisions.

- [ ] **Step 6: Commit final evidence**

```bash
git add HANDOFF_2026-07-18.md dist reports/alignment-ensemble-report.json \
  reports/alignment-ensemble-report.html
git commit -m "chore: finalize secondary alignment ensemble evidence"
```

- [ ] **Step 7: Request final review and finish the branch**

Review all commits from the plan base through HEAD for spec compliance, security,
determinism, and regressions. Fix every Critical or Important finding, rerun focused
and full verification, then use `superpowers:finishing-a-development-branch`.
