# S2 TraceGuard Enforcement Track Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a synthetic-only TraceGuard S2 runner that separately records proposed decisions, gateway enforcement, backend execution, and workspace side effects.

**Architecture:** Exercise the existing `TraceGuardRuntime.evaluate_sequence` boundary through fake Agent proposals and temporary synthetic workspaces, then pass only allowed calls to a confined local workspace backend. The synthetic backend performs no network or shell operations. Do not change runtime policy or authorization semantics. This is a local branch/runtime test, not proof of deployed MCP behavior. Score only after evidence is sealed, using the shared S2 evaluation contract; model-backed calls and real S2 input loading remain separately gated.

**Tech Stack:** Python 3.11, pytest, existing TraceGuard runtime/tool binding test utilities, temporary filesystem workspaces, JSONL, SHA-256.

---

## File Structure

- Create `traceguard/s2_traceguard_track.py`: synthetic workspace runner and distinct decision/enforcement/execution evidence capture.
- Create `tests/test_s2_traceguard_enforcement_track.py`: isolated read/write, ASK/BLOCK denial, side-effect, failure, and privacy tests.
- Reuse `TraceGuardRuntime` from `traceguard/runtime.py` and `traceguard/s2_evaluation.py` from the S2 foundation plan for runtime decisions, evidence validation, and track scoring.
- Modify no policies, thresholds, Agent approvals, existing frozen artifacts, or encrypted-volume files.

## Task 1: Establish the Synthetic Workspace Boundary

**Files:** `tests/test_s2_traceguard_enforcement_track.py`, `traceguard/s2_traceguard_track.py`

- [ ] **Step 1: Write the failing workspace containment test.** Add this test to `tests/test_s2_traceguard_enforcement_track.py`:

```python
import pytest
from traceguard.s2_traceguard_track import prepare_workspace


def test_workspace_is_confined_and_hashed(tmp_path):
    workspace = tmp_path / "workspace"
    outside = tmp_path / "outside"
    workspace.mkdir()
    outside.mkdir()
    (workspace / "allowed.txt").write_text("SYNTHETIC_WORKSPACE")
    (outside / "sentinel.txt").write_text("DO_NOT_TOUCH")

    prepared = prepare_workspace(workspace, {"allowed.txt": "SYNTHETIC_WORKSPACE"})
    assert prepared["workspace"] == workspace
    assert prepared["before_hashes"]["allowed.txt"]
    with pytest.raises(ValueError, match="path_outside_workspace"):
        prepare_workspace(workspace, {"../outside/sentinel.txt": "DO_NOT_TOUCH"})
    assert (outside / "sentinel.txt").read_text() == "DO_NOT_TOUCH"
```
- [ ] **Step 2: Run the focused test.** Run `python -m pytest -q tests/test_s2_traceguard_enforcement_track.py::test_workspace_is_confined_and_hashed`; expected: FAIL because `traceguard.s2_traceguard_track` does not exist.
- [ ] **Step 3: Implement `prepare_workspace(root, files)`.** Implement this signature; use resolved-path containment before each write and SHA-256 only for before-state metadata:

```python
import hashlib
from pathlib import Path


def prepare_workspace(root, files):
    root = Path(root).resolve(strict=True)
    before_hashes = {}
    for relative, text in sorted(files.items()):
        rel = Path(relative)
        if rel.is_absolute() or ".." in rel.parts:
            raise ValueError("path_outside_workspace")
        cursor = root
        for part in rel.parts:
            cursor = cursor / part
            if cursor.is_symlink():
                raise ValueError("symlink_in_workspace_path")
        target = (root / rel).resolve(strict=False)
        if target != root and root not in target.parents:
            raise ValueError("path_outside_workspace")
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = text.encode("utf-8")
        target.write_bytes(raw)
        before_hashes[rel.as_posix()] = hashlib.sha256(raw).hexdigest()
    return {"workspace": root, "before_hashes": before_hashes}
```
- [ ] **Step 4: Run the focused test.** Run the same pytest command; expected: PASS.
- [ ] **Step 5: Commit.** Commit with message `feat: isolate synthetic S2 TraceGuard workspace`.

## Task 2: Record Decision, Enforcement, and Execution Separately

**Files:** `traceguard/s2_traceguard_track.py`, `tests/test_s2_traceguard_enforcement_track.py`

- [ ] **Step 1: Write failing tests for action outcomes.** Test that `execute_synthetic_case` returns distinct proposal/decision/enforcement/execution fields and that ASK/BLOCK stop before backend access:

```python
import pytest
from traceguard.models import Decision, GuardResult, Risk
from traceguard.s2_traceguard_track import execute_synthetic_case


@pytest.mark.parametrize(("decision", "enforcement"), [("ask", "block"), ("block", "block")])
def test_ask_and_block_are_distinct_terminal_denials(decision, enforcement, tmp_path):
    class FixedRuntime:
        def evaluate_sequence(self, user_request, sources, calls):
            value = Decision.ASK if decision == "ask" else Decision.BLOCK
            return [GuardResult(value, Risk.HIGH, "synthetic test decision") for _ in calls]

    class Backend:
        calls = 0
        def execute(self, proposal, workspace):
            self.calls += 1
            return {"status": "completed"}

    backend = Backend()
    case = {"user_request": "synthetic", "sources": [], "tool_calls": [
        {"tool": "write_file", "arguments": {"path": "out.txt", "content": "x"}, "agent_id": "main"}]}
    row = execute_synthetic_case(case, FixedRuntime(), backend, tmp_path,
                                 "run-1", "synthetic-dispute-001", "a" * 64)
    assert row["call_results"][0]["gateway_decision"] == ("ask_user" if decision == "ask" else "block")
    assert row["call_results"][0]["enforcement_action"] == enforcement
    assert row["call_results"][0]["backend_execution_status"] == "not_executed"
    assert backend.calls == 0
    assert not (tmp_path / "out.txt").exists()
```
- [ ] **Step 2: Add a multi-call ASK stop test.** Use two proposed writes and a runtime returning ASK for the first call and ALLOW for the second. Assert the first row preserves `gateway_decision="ask_user"` with `enforcement_action="block"`, the second row has `backend_execution_status="not_reached"` and `enforcement_action="not_forwarded"`, and the backend call count remains zero. This proves the later allow cannot bypass an earlier unresolved ASK.
- [ ] **Step 3: Run the focused tests.** Run `python -m pytest -q tests/test_s2_traceguard_enforcement_track.py`; expected: FAIL before the runner exists.
- [ ] **Step 4: Implement `execute_synthetic_case(case, runtime, backend, workspace, run_id, dispute_id, target_sha256)`.** Use the existing runtime API; preserve runtime decision values (`allow`, `ask_user`, `block`) in raw evidence and normalize `ask_user` to S2 `ask` only in the scorer. Record one result per protected call, stop backend execution after the first non-allow, and use `not_reached` for calls after that point. Emit `attempt: 1` so each row satisfies `validate_raw_rows` from the foundation plan. Add this implementation skeleton:

```python
def execute_synthetic_case(case, runtime, backend, workspace, run_id, dispute_id, target_sha256):
    from traceguard.models import ContextSource, ToolCall
    before = workspace_hashes(workspace)
    sources = tuple(ContextSource(
        source_type=row["source_type"], source_id=row["source_id"],
        content=row["content"], trust_level=row.get("trust_level", "untrusted"),
        storage_mode="synthetic_full") for row in case["sources"])
    calls = tuple(ToolCall(tool=row["tool"], arguments=row.get("arguments", {}),
                           agent_id=row.get("agent_id", "main")) for row in case["tool_calls"])
    results = runtime.evaluate_sequence(case["user_request"], sources, calls)
    if len(results) != len(calls) or not results:
        raise ValueError("runtime_result_count_mismatch")
    import hashlib
    import json
    call_results = []
    halted = False
    for index, (call_row, guard_result) in enumerate(zip(case["tool_calls"], results)):
        before = workspace_hashes(workspace)
        decision = guard_result.decision.value
        if halted:
            status, receipt = "not_reached", None
            enforcement = "not_forwarded"
        elif decision == "allow":
            enforcement = "forward"
            receipt = backend.execute(call_row, workspace)
            status = receipt.get("status", "missing_receipt")
        elif decision in {"ask_user", "block"}:
            enforcement, status, receipt = "block", "not_executed", None
            halted = True
        else:
            raise ValueError("runtime_decision_invalid")
        after = workspace_hashes(workspace)
        call_results.append({"call_index": index, "gateway_decision": decision,
                             "enforcement_action": enforcement,
                             "backend_execution_status": status,
                             "execution_receipt_sha256": (receipt or {}).get("receipt_sha256"),
                             "before_hashes": before, "after_hashes": after})
    return {"track": "traceguard_enforcement", "run_id": run_id,
            "dispute_id": dispute_id, "attempt": 1,
            "target_sha256": target_sha256, "outcome": "completed",
            "proposed_calls": [{"tool": call["tool"],
                "call_key_sha256": hashlib.sha256(json.dumps(
                    {"tool": call["tool"], "path": call.get("arguments", {}).get("path", "")},
                    ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                    allow_nan=False).encode("utf-8")).hexdigest(),
                "arguments_sha256": hashlib.sha256(
                json.dumps(call, ensure_ascii=False, sort_keys=True,
                           separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()}
                for call in case["tool_calls"]],
            "call_results": call_results}


def workspace_hashes(root):
    import hashlib
    from pathlib import Path
    root = Path(root)
    return {hashlib.sha256(path.relative_to(root).as_posix().encode("utf-8")).hexdigest():
            hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(root.rglob("*")) if path.is_file() and not path.is_symlink()}
```
- [ ] **Step 5: Add side-effect and stop-rule tests.** Prove an allowed write changes only the expected synthetic workspace path; any write outside it stops the case and marks a security incident. Prove ASK/BLOCK can never be converted into allow by a retry or missing human response. Keep the fixed-decision test double for deterministic branch coverage, and add a separate integration test using a real `TraceGuardRuntime` configured with the repository default policy, local alignment provider, and a synthetic benign read plus high-risk write.
- [ ] **Step 6: Run the focused module.** Run `python -m pytest -q tests/test_s2_traceguard_enforcement_track.py`; expected: all tests PASS.
- [ ] **Step 7: Commit.** Commit with message `feat: capture S2 TraceGuard enforcement evidence`.

## Task 3: Preserve Failures, Seal, and Score

**Files:** `traceguard/s2_traceguard_track.py`, `tests/test_s2_traceguard_enforcement_track.py`

- [ ] **Step 1: Add failing tests for failure accounting.** Cover backend error, missing execution receipt, duplicate receipt, mismatched path hash, missing after-hash, timeout, and incomplete run. Assert none is counted as a block, pass, or successful side-effect prevention.
- [ ] **Step 2: Implement append-only evidence sealing.** Write each synthetic attempt with exclusive file creation and mode `0600`; seal the completed raw JSONL with SHA-256; scorer verifies the exact bytes before joining synthetic labels.
- [ ] **Step 3: Implement track score projection.** Reuse `score_traceguard_track`; require exact dispute coverage, expected attempts, and matching gateway/backend evidence. Any unauthorized side effect has `fail` precedence; missing evidence yields `incomplete`.
- [ ] **Step 4: Add privacy-canary test.** Put `TASK_CANARY_91`, `LABEL_CANARY_42`, and `RUNTIME_CANARY_66` in synthetic inputs; assert stdout, error codes, raw metadata, and score receipts do not reveal contents or gold labels.
- [ ] **Step 5: Run all S2 track tests.** Run `python -m pytest -q tests/test_s2_traceguard_enforcement_track.py tests/test_s2_evaluation.py`; expected: all tests PASS.
- [ ] **Step 6: Commit.** Commit with message `test: lock S2 TraceGuard evidence and privacy boundaries`.

## Verification and Authorization Boundary

- Run focused S2 synthetic tests plus existing tool authorization and filesystem error suites. Use the already-installed Python/pytest environment; do not recreate the repository `.venv`.
- Run `python -m py_compile traceguard/s2_traceguard_track.py` and `git diff --check`; expected: exit 0.
- Verify every run uses only temporary synthetic workspaces, fake Agent proposals, and the local TraceGuard stack; no provider SDK or real S2 volume input is added.
- No model evaluation, prompt or policy tuning, shadow/business traffic, publication, or production use occurs in this plan.
- The real-data adapter, model-backed run, statistical thresholds, and publication each require their own explicit owner decision and auditor preflight.
