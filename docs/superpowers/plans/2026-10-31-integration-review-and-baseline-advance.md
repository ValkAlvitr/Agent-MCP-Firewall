# ASK Enforcement Integration Review and Baseline Advance Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to carry out this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Independently review the completed ASK-enforcement integration and prepare a clean, evidence-backed fast-forward candidate for `product/baseline-v0` without changing the currently dirty baseline worktree.

**Architecture:** Treat `integration/ask-enforcement-p1` at `adfb074fe012c00e9ce297cac7420a7d918ee667` as the candidate and `product/baseline-v0` at `bbef0a5add0f6847ba97cb3c8de6adf941d1015d` as its base. Review the policy and Agent/MCP enforcement changes, then verify the existing HEAD-bound product CI and P1-1/P1-2 Compose evidence from a detached clean worktree. Do not merge P1-3 or move the checked-out baseline branch; stop with a concrete review package for the owner to decide the final branch update.

**Tech Stack:** Git worktrees, Python 3.11, uv, pytest, Docker Compose, TraceGuard release manifests and acceptance JSON.

---

### Task 1: Freeze the candidate boundary and evidence references

**Files:**
- Read: `docs/superpowers/specs/2026-10-31-decision-enforcement-separation-design.md`
- Read: `docs/superpowers/plans/2026-10-31-ask-enforcement-integration.md`
- Read: `reports/product-release-ask-enforcement-p1-closeout/release-manifest.json`
- Read: `reports/product-release-ask-enforcement-p1-closeout/product-ci.log`
- Read: `reports/product-release-ask-enforcement-p1-closeout/p1-1-host-acceptance.json`
- Read: `reports/product-release-ask-enforcement-p1-closeout/p1-2-agent-mcp-offline.json`

- [x] **Step 1: Confirm the exact ancestry and clean-source boundary**

Run from the repository root:

```bash
git merge-base product/baseline-v0 integration/ask-enforcement-p1
git rev-list --left-right --count product/baseline-v0...integration/ask-enforcement-p1
git status --short --branch
```

Expected: merge base is `bbef0a5add0f6847ba97cb3c8de6adf941d1015d`; divergence is `0 49`. The current root worktree has pre-existing modified documentation/report artifacts and untracked evidence. Preserve them exactly; do not switch, reset, stash, clean, or merge in that worktree.

- [x] **Step 2: Verify the HEAD-bound closeout evidence**

Run:

```bash
python3 - <<'PY'
import json
from pathlib import Path

root = Path("reports/product-release-ask-enforcement-p1-closeout")
manifest = json.loads((root / "release-manifest.json").read_text())
environment = json.loads((root / "environment.json").read_text())
p11 = json.loads((root / "p1-1-host-acceptance.json").read_text())
p12 = json.loads((root / "p1-2-agent-mcp-offline.json").read_text())
log = (root / "product-ci.log").read_text()

assert manifest["git_commit"] == "adfb074fe012c00e9ce297cac7420a7d918ee667"
assert manifest["git_commit"] == environment["source_revision"]
assert manifest["git_tree"] == environment["source_tree"]
assert "414 passed" in log and "product_ci=passed" in log
assert p11["status"] == p12["status"] == "PASS"
assert p11["environment"]["image_id"] == manifest["image_id"]
assert p12["environment"]["image_id"] == manifest["image_id"]
assert p11["environment"]["git_revision"] == p12["environment"]["git_revision"] == manifest["git_commit"]
assert len(p11["cases"]) == len(p12["cases"]) == 20
assert all(case["passed"] is True for case in p11["cases"] + p12["cases"])
print(manifest["git_commit"], manifest["git_tree"], manifest["image_id"])
PY
```

Expected: all assertions pass; product CI is 414 passed; P1-1 and P1-2 are each 20/20 PASS and cite the same commit and image. Optional PostgreSQL/Qdrant checks and the live-model lane remain `not_run`, not passes.

- [x] **Step 3: Record scope exclusions for the review**

Compare `git diff --name-status product/baseline-v0...integration/ask-enforcement-p1` with the integration plan. Confirm the candidate contains the decision-enforcement change and P1-1/P1-2 host implementation, while P1-3 evaluation commits are absent. The candidate decision contract is ALLOW=`0/forward`, BLOCK=`1/block`, ASK=`2/block`; ASK remains a distinct policy and audit classification.

Expected: no P1-3 evaluation protocol, dataset, labels, or threshold changes are included in this candidate.

### Task 2: Review the authorization and enforcement paths

**Files:**
- Review: `traceguard/models.py`
- Review: `traceguard/mcp_proxy.py`
- Review: `traceguard/mcp_stdio.py`
- Review: `traceguard/gateway_http.py`
- Review: `traceguard/agent_sdk.py`
- Review: `traceguard/agent_mcp.py`
- Review: `traceguard/langgraph_mcp.py`
- Review: `tests/test_decision_enforcement.py`
- Review: `tests/test_mcp_proxy.py`
- Review: `tests/test_gateway_http.py`
- Review: `tests/test_agent_mcp.py`
- Review: `tests/test_langgraph_mcp.py`
- Review: `tests/test_trusted_agent_host_acceptance.py`
- Review: `tests/test_trusted_agent_host_http.py`
- Review: `tests/test_trusted_agent_host_agent.py`

- [x] **Step 1: Inspect the complete candidate diff**

Run:

```bash
git diff --check product/baseline-v0...integration/ask-enforcement-p1
git diff --stat product/baseline-v0...integration/ask-enforcement-p1
git diff --name-status product/baseline-v0...integration/ask-enforcement-p1
```

Expected: no whitespace errors. Review the listed changes for unrelated files, generated reports, secrets, local paths, or changes outside P1-1/P1-2 and decision-enforcement scope.

- [x] **Step 2: Verify ASK cannot be converted into execution permission**

Trace a single ASK call through stdio, HTTP, SDK hooks, and Agent MCP. For every entry point verify that the result preserves `decision="ask_user"` and `decision_code=2`, emits `enforcement_action="block"`, creates no new approval, and never forwards to the backend. Verify a caller-supplied or legacy approval ID cannot change the outcome. Verify BLOCK remains code 1 and ALLOW alone is forwarded.

Expected: each layer agrees on the same decision/enforcement contract; audit fields do not rewrite ASK into BLOCK.

- [x] **Step 3: Run focused regression on the candidate worktree**

Run from `.worktrees/ask-enforcement-p1-integration`:

```bash
uv run --frozen pytest -q \
  tests/test_decision_enforcement.py \
  tests/test_mcp_proxy.py tests/test_gateway_http.py \
  tests/test_agent_sdk.py tests/test_langchain_hook.py \
  tests/test_agent_mcp.py tests/test_langgraph_mcp.py \
  tests/test_trusted_agent_host_acceptance.py \
  tests/test_trusted_agent_host_http.py \
  tests/test_trusted_agent_host_agent.py
```

Expected: exit 0. Record the exact count. If review exposes a real defect, add a focused failing regression first, fix only that issue on a follow-up integration commit, then rerun product CI and both Compose acceptances because any code change invalidates the current image/report binding.

### Task 3: Build a clean baseline candidate without touching the root worktree

**Files:**
- Create worktree: `.worktrees/product-baseline-integration-adfb074/`
- Read: `reports/product-release-ask-enforcement-p1-closeout/`

- [x] **Step 1: Create a detached worktree at the baseline commit**

Run:

```bash
git worktree add --detach .worktrees/product-baseline-integration-adfb074 bbef0a5add0f6847ba97cb3c8de6adf941d1015d
```

Expected: the new worktree starts at the exact baseline commit. The existing `product/baseline-v0` worktree and all of its uncommitted files remain untouched.

- [x] **Step 2: Advance only the detached candidate worktree**

Run inside `.worktrees/product-baseline-integration-adfb074/`:

```bash
git merge --ff-only integration/ask-enforcement-p1
git rev-parse HEAD
git status --short --branch
```

Expected: fast-forward succeeds to `adfb074fe012c00e9ce297cac7420a7d918ee667`; no merge commit is created; the candidate worktree has no tracked or untracked changes, and the integration source has no tracked changes (its five pre-existing, untracked closeout evidence directories remain untouched). If the fast-forward unexpectedly fails, stop and report the actual graph instead of resolving by resetting or rewriting either branch.

- [x] **Step 3: Verify existing release evidence applies to the detached candidate**

Run the following from `.worktrees/product-baseline-integration-adfb074/`. The reports are intentionally read from the sibling integration worktree because they are untracked evidence and are not copied into the detached candidate:

```bash
python3 - <<'PY'
import json
from pathlib import Path

root = Path("../ask-enforcement-p1-integration/reports/product-release-ask-enforcement-p1-closeout")
manifest = json.loads((root / "release-manifest.json").read_text())
environment = json.loads((root / "environment.json").read_text())
p11 = json.loads((root / "p1-1-host-acceptance.json").read_text())
p12 = json.loads((root / "p1-2-agent-mcp-offline.json").read_text())

assert manifest["git_commit"] == "adfb074fe012c00e9ce297cac7420a7d918ee667"
assert manifest["git_commit"] == __import__("subprocess").check_output(
    ["git", "rev-parse", "HEAD"], text=True).strip()
assert manifest["git_tree"] == environment["source_tree"]
assert p11["status"] == p12["status"] == "PASS"
assert p11["environment"]["image_id"] == p12["environment"]["image_id"] == manifest["image_id"]
print(manifest["git_commit"], manifest["git_tree"], manifest["image_id"])
PY
git rev-parse HEAD^{tree}
```

Expected: HEAD and tree exactly match the existing release manifest. Reuse the already recorded PASS evidence; do not rebuild or rerun Compose unless a source commit changes.

### Task 4: Prepare the review handoff and stop before branch promotion

**Files:**
- Read: `reports/product-release-ask-enforcement-p1-closeout/`
- Read: current root `git status --short --branch`

- [x] **Step 1: Recheck candidate cleanup and evidence limits**

Run from the repository root:

```bash
python3 - <<'PY'
import json
import subprocess
from pathlib import Path

root = Path(".worktrees/ask-enforcement-p1-integration/reports/product-release-ask-enforcement-p1-closeout")
names = ("p1-1-host-acceptance.json", "p1-2-agent-mcp-offline.json")
projects = []
for name in names:
    report = json.loads((root / name).read_text())
    assert report["environment"]["cleanup_ok"] is True
    projects.append(report["environment"]["project"])

commands = {
    "containers": ["docker", "ps", "-aq"],
    "networks": ["docker", "network", "ls", "-q"],
    "volumes": ["docker", "volume", "ls", "-q"],
}
for project in projects:
    for kind, command in commands.items():
        result = subprocess.run(
            command + ["--filter", f"label=com.docker.compose.project={project}"],
            check=True, capture_output=True, text=True)
        assert not result.stdout.strip(), (project, kind, result.stdout)
    print(project, "clean")
PY
```

Expected: both project names print `clean`. Record that optional PostgreSQL/Qdrant integrations and the live-model lane were not run.

- [x] **Step 2: Present the review package**

Report the integration HEAD, common ancestor, 49-commit advance, changed decision behavior, focused and product CI test counts, P1-1/P1-2 results, image ID, closeout evidence path, P1-3 exclusion, and the root worktree's pre-existing dirty state. Distinguish verified facts from decisions still pending.

- [x] **Step 3: Stop for explicit promotion decision**

Do not advance the checked-out `product/baseline-v0` ref from the dirty root worktree, do not clean or stash its existing changes, and do not merge `feature/p1-3-independent-evaluation`. Present the detached candidate for review and wait for explicit direction before promoting `adfb074` to the product branch.

Expected: integration is fully reviewable in a clean candidate worktree; the current baseline ref and its pre-existing workspace changes remain unchanged.

---

## Promotion Record (2026-10-31)

Review package accepted by the owner. `product/baseline-v0` fast-forwarded
`bbef0a5 -> adfb074` in the root worktree via `git merge --ff-only
integration/ask-enforcement-p1`. Pre-existing uncommitted files were verified
non-overlapping with the 61 merge-changed files beforehand and are preserved
unchanged. Post-promotion checks: branch ref and HEAD both `adfb074`, tree
`138b06987b70d0411e1fcb9d6326bf311418638b` matches the release manifest,
decision contract imports verified in the root worktree. The detached
candidate worktree `.worktrees/product-baseline-integration-adfb074` was
removed after promotion. P1-3 remains unmerged.

Independent post-promotion verification on `adfb074`: the focused ASK and
trusted-agent regression command passed **224 tests**. The closeout evidence
remains bound to CI (414 passed), P1-1 (20/20), P1-2 (20/20), and image
`sha256:dfceeaae1638e0c02c8ac5f710a5e161cec9c536af0393578a9dcd6b834bf4f1`.
