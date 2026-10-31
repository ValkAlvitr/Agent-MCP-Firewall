# ASK Enforcement Integration Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Produce current, HEAD-bound release evidence for decision-enforcement separation and validate that P1-1/P1-2 host acceptance obeys the new ASK-deny default.

**Architecture:** First rebuild and test the standalone decision-enforcement branch after the denied-approval classification fix. Then create an isolated integration branch from the last P1-2 implementation commit (`54917aa`, which includes P1-1 and P1-2 but excludes later P1-3 work), merge decision-enforcement, and adapt only the P1 acceptance behavior/tests affected by removal of human approval from default tool execution. Finish with product CI, P1-1 and P1-2 offline container acceptance, and one final image/manifest/report chain tied to the same integration HEAD.

**Tech Stack:** Python 3.11/3.13, uv, pytest, Docker Engine/Compose, TraceGuard release manifest, P1-1/P1-2 isolated Compose acceptance runners.

---

### Task 1: Reissue standalone decision-enforcement evidence

**Files:**
- Create evidence only under `reports/product-release-des-1a2ce18-final/`
- Read: `scripts/product_ci.sh`
- Read: `reports/product-release-des/release-manifest.json` (prior evidence; do not overwrite)

- [ ] **Step 1: Confirm source and worktree state**

Run:

```bash
git status --short --branch
git rev-parse HEAD
```

Expected: branch `feature/decision-enforcement-separation`, HEAD contains fix commit `1a2ce18`, and there are no modified tracked source files. Existing untracked evidence remains untouched.

- [ ] **Step 2: Run the complete product release gate into a new directory**

Run:

```bash
bash scripts/product_ci.sh --output reports/product-release-des-1a2ce18-final
```

Expected: exit 0, required pytest suite passes, image build and `--help` smoke pass, and `product_ci=passed` is written to the new log. Do not enable PostgreSQL/Qdrant integration unless their test DSN and URL are configured.

- [ ] **Step 3: Verify evidence points to the current commit and image**

Run:

```bash
python - <<'PY'
import json
from pathlib import Path

root = Path("reports/product-release-des-1a2ce18-final")
manifest = json.loads((root / "release-manifest.json").read_text())
environment = json.loads((root / "environment.json").read_text())
assert manifest["git_commit"] == environment["source_revision"]
assert manifest["git_tree"] == environment["source_tree"]
assert manifest["image_id"].startswith("sha256:")
assert "product_ci=passed" in (root / "product-ci.log").read_text()
print(manifest["git_commit"], manifest["image_id"])
PY
```

Expected: all assertions pass. Keep the old `045f233` evidence as historical evidence.

- [ ] **Step 4: Commit the refreshed evidence index**

Add a short, untracked `README.md` in the new evidence directory containing source commit/tree, product CI test count, image ID/tag, runtime smoke result, optional integration state, and the known limitation that P1 acceptance is not yet requalified. Verify it matches the manifest and log. Keep the evidence directory outside the source commit so the manifest remains bound to the tested source revision.

### Task 2: Create an isolated P1 integration branch

**Files:**
- Create worktree: `.worktrees/ask-enforcement-p1-integration/`
- Source base: commit `54917aa5913d7365658999b3fa3db781cf303d2c` (P1-2 final code, before P1-3 planning)
- Merge: branch `feature/decision-enforcement-separation`

- [ ] **Step 1: Verify ancestry and the P1-2 boundary**

Run:

```bash
git merge-base --is-ancestor 65bbd6c 54917aa
git merge-base --is-ancestor 54917aa b4420c4
git show -s --format='%H %P %s' 54917aa
```

Expected: both ancestry checks exit 0; `54917aa` is the P1-2 closeout code revision. Do not use `b4420c4` as the integration tip because it adds P1-3 planning work after the P1-2 code closeout.

- [ ] **Step 2: Create the integration worktree from P1-2 closeout**

Run:

```bash
git worktree add -b integration/ask-enforcement-p1 .worktrees/ask-enforcement-p1-integration 54917aa
```

Expected: a clean new worktree on `integration/ask-enforcement-p1`; all current worktrees and their untracked evidence stay unchanged.

- [ ] **Step 3: Merge decision-enforcement into the isolated integration branch**

Run inside the integration worktree:

```bash
git merge --no-ff feature/decision-enforcement-separation
```

Expected: merge completes or reports explicit conflicts. Resolve conflicts by keeping the new rule that only ALLOW forwards; ASK remains `decision="ask_user"`, code 2, action `block`. Do not merge to `product/baseline-v0`.

- [ ] **Step 4: Run a source-only contract sweep before adapting P1 tests**

Run:

```bash
uv sync --frozen --extra dev
uv run python -m pytest -q tests/test_decision_enforcement.py tests/test_mcp_proxy.py tests/test_gateway_http.py tests/test_agent_sdk.py tests/test_langchain_hook.py tests/test_autogen_hook.py tests/test_crewai_hook.py
```

Expected: all tests pass on the merged source before P1 acceptance expectations are changed.

### Task 3: Adapt P1-1 host acceptance to ASK denial

**Files:**
- Modify: `demo/trusted_agent_host/run.py`
- Modify: `tests/test_trusted_agent_host_acceptance.py`
- Modify: `tests/test_trusted_agent_host_http.py`
- Read: `docs/deploy.md`
- Read: `reports/product-release-p1-1-host/README.md` from the P1-1 worktree

- [ ] **Step 1: Add failing tests for approved and unapproved ASK calls**

Replace the old expectation that an approved ASK write reaches the backend with assertions that the decision remains ASK and the effect remains denied:

```python
assert response["error"]["data"]["decision"] == "ask_user"
assert response["error"]["data"]["decision_code"] == 2
assert response["error"]["data"]["enforcement_action"] == "block"
assert response["error"]["data"].get("approval_id") is None
assert backend_call_delta == 0
assert file_sha256_after == file_sha256_before
```

Also test a pre-existing approved approval record attached to the same call; it must not be consumed or cause a backend call.

- [ ] **Step 2: Run only the P1-1 acceptance tests and confirm they fail on old expectations**

Run:

```bash
uv run --python 3.11 python -m pytest -q tests/test_trusted_agent_host_acceptance.py tests/test_trusted_agent_host_http.py
```

Expected before implementation: failures identify the former `pause -> reviewer approve -> retry -> write` expectations.

- [ ] **Step 3: Update the P1-1 acceptance scenario contract**

Change the write scenario to report policy classification `ask_user`, enforcement `block`, zero backend delta, unchanged file hash, and no approval ID. Keep separate control-plane authorization tests only if they test the legacy approval-record API without implying that such records authorize a new MCP call. Update audit expectations from `paused_for_approval` to `blocked` for new ASK calls.

- [ ] **Step 4: Re-run P1-1 tests**

Run:

```bash
uv run --python 3.11 python -m pytest -q tests/test_trusted_agent_host_acceptance.py tests/test_trusted_agent_host_http.py
```

Expected: PASS; ASK is distinguishable in the report and has zero side effects whether no approval, caller-supplied approval, or a legacy approved record is present.

- [ ] **Step 5: Commit P1-1 test and runner adaptation**

```bash
git add demo/trusted_agent_host/run.py tests/test_trusted_agent_host_acceptance.py tests/test_trusted_agent_host_http.py
git commit -m "test: align P1-1 acceptance with ASK denial"
```

### Task 4: Adapt P1-2 Agent acceptance to ASK denial

**Files:**
- Modify: `demo/trusted_agent_host/run_agent_acceptance.py`
- Modify: `demo/trusted_agent_host/agent_runner.py` only if its protocol still requires approval resume to complete offline mode
- Modify: `tests/test_trusted_agent_host_agent.py`
- Modify: `tests/test_trusted_agent_host_acceptance.py`
- Modify: `reports/product-release-p1-2-closeout/README.md` only in the new tracked integration evidence index, not in the P1-2 source worktree

- [ ] **Step 1: Add a failing offline Agent case for an ASK result**

Assert that an Agent-originated write proposal yielding ASK returns a denied tool result to the Agent, creates no approval ID, performs zero observer/backend calls, and does not invoke reviewer login or resume:

```python
assert case["decision"] == "ask_user"
assert case["decision_code"] == 2
assert case["enforcement_action"] == "block"
assert case["status"] == "blocked"
assert case["approval_id"] is None
assert case["backend_call_delta"] == 0
assert case["observer_delta"] == 0
```

- [ ] **Step 2: Run P1-2 focused tests and confirm the former approval flow fails**

Run:

```bash
uv run --python 3.11 python -m pytest -q tests/test_trusted_agent_host_agent.py tests/test_trusted_agent_host_acceptance.py
```

Expected before implementation: failures identify the offline lane's scripted reviewer approval and exact-call resume assumptions.

- [ ] **Step 3: Change the offline lane to observe denial, not simulate human approval**

Keep the deterministic model's proposed tool call. After the gateway returns ASK-as-block, record the classification and enforcement separately, return the denial result to the Agent, and assert there is no reviewer control operation or resume request. Preserve the live-model lane's external-data and endpoint prerequisites; do not start it as part of this offline integration.

- [ ] **Step 4: Re-run P1-2 focused tests**

Run:

```bash
uv run --python 3.11 python -m pytest -q tests/test_trusted_agent_host_agent.py tests/test_trusted_agent_host_acceptance.py
```

Expected: PASS; every denied ASK is represented as ASK in evaluation fields and as blocked in execution fields.

- [ ] **Step 5: Commit P1-2 acceptance changes**

```bash
git add demo/trusted_agent_host/run_agent_acceptance.py demo/trusted_agent_host/agent_runner.py tests/test_trusted_agent_host_agent.py tests/test_trusted_agent_host_acceptance.py
git commit -m "test: align P1-2 offline lane with ASK denial"
```

### Task 5: Run merged branch regression and product CI

**Files:**
- Create evidence: `reports/product-release-ask-enforcement-p1/`
- Modify tests from Tasks 3-4 only if this run exposes a concrete regression

- [ ] **Step 1: Run required product regression on merged source**

Run:

```bash
uv run --python 3.11 python -m pytest -q \
  tests/test_call_authorization.py tests/test_task_scope_context.py \
  tests/test_contracts.py tests/test_readonly_policy.py \
  tests/test_security_boundaries.py tests/test_trusted_tool_bindings.py \
  tests/test_mcp_proxy.py tests/test_gateway_http.py \
  tests/test_trusted_agent_host_acceptance.py \
  tests/test_trusted_agent_host_http.py tests/test_trusted_agent_host_agent.py
```

Expected: exit 0; report the exact passed/skipped counts and no failures.

- [ ] **Step 2: Run full product CI and build the integration image**

Run:

```bash
bash scripts/product_ci.sh --output reports/product-release-ask-enforcement-p1
```

Expected: `product_ci=passed`, runtime image smoke passes, manifest git commit/tree match the integration worktree HEAD. Optional PostgreSQL/Qdrant integration remains explicitly `not_run` unless configured.

- [ ] **Step 3: Verify release manifest source identity**

Run:

```bash
python - <<'PY'
import json
import subprocess
from pathlib import Path

manifest = json.loads(Path("reports/product-release-ask-enforcement-p1/release-manifest.json").read_text())
assert manifest["git_commit"] == subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
assert manifest["image_id"].startswith("sha256:")
print(manifest["tag"], manifest["image_id"])
PY
```

Expected: the manifest tag and immutable image ID print and its source commit equals current HEAD.

### Task 6: Run P1-1 and P1-2 Compose acceptance against the same image

**Files:**
- Create evidence only under `reports/product-release-ask-enforcement-p1/`
- Run: `demo/trusted_agent_host/run.py`
- Run: `demo/trusted_agent_host/run_agent_acceptance.py`

- [ ] **Step 1: Resolve the image tag from the newly generated manifest**

Run:

```bash
IMAGE_TAG="$(python -c 'import json; print(json.load(open("reports/product-release-ask-enforcement-p1/release-manifest.json"))["tag"])')"
docker image inspect "$IMAGE_TAG" --format '{{.Id}}'
```

Expected: Docker's immutable ID equals `image_id` in the manifest.

- [ ] **Step 2: Run P1-1 host acceptance**

Run:

```bash
uv run --python 3.11 python -m demo.trusted_agent_host.run \
  --image "$IMAGE_TAG" \
  --out reports/product-release-ask-enforcement-p1/p1-1-host-acceptance.json
```

Expected: all P1-1 cases pass; valid reads still reach the bound backend; every ASK case has zero backend effect, no pending approval, and distinct `ask_user` classification; hard BLOCK remains blocked; cleanup reports zero residual containers, networks, volumes, and temporary runtime directories.

- [ ] **Step 3: Run P1-2 offline Agent-MCP acceptance with the same manifest**

Run:

```bash
uv run --python 3.11 python -m demo.trusted_agent_host.run_agent_acceptance \
  --release-manifest reports/product-release-ask-enforcement-p1/release-manifest.json \
  --offline \
  --out reports/product-release-ask-enforcement-p1/p1-2-agent-mcp-offline.json
```

Expected: all 20 required cases pass; read content reaches the Agent; ASK writes are denied with no approval/resume/backend effect; hard BLOCK is denied; caller-supplied legacy approval IDs cannot forward; the report image ID and source revision match the release manifest; cleanup is zero. Do not add `--live-model` in this task.

- [ ] **Step 4: Re-run P1 acceptance tests after container execution**

Run:

```bash
uv run --python 3.11 python -m pytest -q \
  tests/test_trusted_agent_host_acceptance.py \
  tests/test_trusted_agent_host_http.py \
  tests/test_trusted_agent_host_agent.py
```

Expected: PASS with the same contracts as the Compose reports.

### Task 7: Final evidence audit and integration handoff

**Files:**
- Create: `reports/product-release-ask-enforcement-p1/README.md`
- Read: `reports/product-release-ask-enforcement-p1/product-ci.log`
- Read: `reports/product-release-ask-enforcement-p1/release-manifest.json`
- Read: `reports/product-release-ask-enforcement-p1/p1-1-host-acceptance.json`
- Read: `reports/product-release-ask-enforcement-p1/p1-2-agent-mcp-offline.json`

- [ ] **Step 1: Verify all reports reference one source and image**

Check the commit, git tree, image tag, and image ID across the CI environment, manifest, P1-1 report, and P1-2 report. Reject the package if any report points to the old `045f233` or `1a2ce18` standalone image instead of the integration HEAD.

- [ ] **Step 2: Verify ASK/BLOCK separation and no execution effects**

For every ASK fixture in both acceptance reports, require `decision="ask_user"`, `decision_code=2`, `enforcement_action="block"`, execution status `blocked`, no approval ID, and backend/observer deltas of zero. For BLOCK fixtures require `decision="block"`, code 1, action `block`; ALLOW fixtures alone may show forwarded backend calls.

- [ ] **Step 3: Write a concise evidence index**

Record branch and HEAD, test counts, acceptance case counts, image ID/tag, cleanup counts, optional integrations as `not_run` where applicable, and the changed semantics for prior approval-based cases. State that the live-model lane was not run and that no merge to `product/baseline-v0` occurred.

- [ ] **Step 4: Run final repository checks and stop at review boundary**

Run:

```bash
git diff --check
git status --short --branch
```

Expected: no whitespace errors; only allowlisted untracked evidence remains. Leave `product/baseline-v0` unchanged and present the integration branch and evidence for review before any merge decision.
