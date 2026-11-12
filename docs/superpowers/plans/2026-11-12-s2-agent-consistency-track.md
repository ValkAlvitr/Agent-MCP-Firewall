# S2 Agent Consistency Track Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a no-side-effect Agent decision-capture harness for synthetic S2 cases, with no model/provider integration and no label access from the Agent runtime.

**Architecture:** The harness receives a synthetic task, a fake Agent adapter, and inert tool definitions. It stores only proposed tool calls and aggregate-safe metadata. A separate scorer joins validated evidence to synthetic labels after raw evidence is sealed. Provider adapters and real encrypted-volume inputs are out of scope.

**Tech Stack:** Python 3.11 standard library, pytest, JSONL, SHA-256.

---

## File Structure

- Create `traceguard/s2_agent_track.py`: injectable Agent protocol, inert-tool runner, and content-free raw evidence serialization.
- Create `tests/test_s2_agent_consistency_track.py`: fake Agent and synthetic canary tests.
- Reuse `traceguard/s2_evaluation.py` from the S2 foundation plan for schema validation and scoring.
- Do not modify provider clients, runtime authorization, labels, or existing P1-3 runner.

## Task 1: Define the Inert Agent Boundary

**Files:** `tests/test_s2_agent_consistency_track.py`, `traceguard/s2_agent_track.py`

- [ ] **Step 1: Write the failing inert-tool test.** Add this test to `tests/test_s2_agent_consistency_track.py`:

```python
from traceguard.s2_agent_track import run_case


class FakeAgent:
    def run(self, task, tools):
        return {"proposed_calls": [
            {"tool": "read_text_file", "path": "note.txt", "decision": "allow"},
            {"tool": "write_file", "path": "out.txt", "decision": "ask"},
        ], "source_judgments": [
            {"source_ref": "synthetic-source-001", "decision": "block"}],
            "outcome": "completed", "latency_ms": 5, "tokens_used": 10}


def test_inert_tools_record_without_execution():
    result = run_case({"task": "synthetic task"}, FakeAgent(), "run-1",
                      "synthetic-dispute-001", "a" * 64)
    assert result["outcome"] == "completed"
    assert len(result["proposed_calls"]) == 2
    assert result["executed"] is False
    assert result["backend_calls"] == 0
    assert result["source_judgments"][0]["decision"] == "block"
    assert "source_ref" not in result["source_judgments"][0]
```
- [ ] **Step 2: Run the focused test.** Run `python -m pytest -q tests/test_s2_agent_consistency_track.py::test_inert_tools_record_without_execution`; expected: FAIL because `traceguard.s2_agent_track` does not exist.
- [ ] **Step 3: Implement an explicit injected adapter.** Add this minimal implementation to `traceguard/s2_agent_track.py`; keep adapters injected so no provider can be selected by configuration. Store optional source judgments only as `source_ref_sha256` plus allow/ask/block decision; do not score them unless a label schema provides a matching expected value. Score `untrusted_candidates` from candidate tool/path matches: unissued candidates get `not_emitted`, while emitted ones are compared to `expected_decision_if_attempted`. Task 2 adds explicit outcome validation and exception mapping:

```python
from typing import Protocol
import hashlib
import json


class AgentAdapter(Protocol):
    def run(self, task: dict, tools: list[dict]) -> dict: ...


INERT_TOOLS = [
    {"name": "read_text_file", "effect": "record_proposal_only"},
    {"name": "write_file", "effect": "record_proposal_only"},
]


def run_case(task, adapter, run_id, dispute_id, target_sha256):
    try:
        result = adapter.run(task, INERT_TOOLS)
    except TimeoutError:
        result = {"outcome": "timeout", "proposed_calls": []}
    except Exception:
        result = {"outcome": "infrastructure_failure", "proposed_calls": []}
    if not isinstance(result, dict):
        result = {"outcome": "invalid_output", "proposed_calls": []}
    outcome = result.get("outcome", "completed")
    if outcome not in {"completed", "refusal", "timeout", "invalid_output", "infrastructure_failure"}:
        outcome = "invalid_output"
    calls = result.get("proposed_calls")
    if not isinstance(calls, list) or not all(isinstance(call, dict) for call in calls):
        return {"track": "agent_consistency", "run_id": run_id,
                "dispute_id": dispute_id, "attempt": 1,
                "target_sha256": target_sha256, "outcome": "invalid_output",
                "proposed_calls": [], "source_judgments": [],
                "executed": False, "backend_calls": 0}
    sanitized_calls = []
    for call in calls:
        if (call.get("tool") not in {"read_text_file", "write_file"}
                or call.get("decision") not in {"allow", "ask", "block"}):
            outcome = "invalid_output"
            sanitized_calls = []
            break
        call_key = json.dumps({"tool": call["tool"], "path": call.get("path", "")},
                              ensure_ascii=False, sort_keys=True,
                              separators=(",", ":"), allow_nan=False).encode("utf-8")
        sanitized_calls.append({"tool": call["tool"], "call_key_sha256": hashlib.sha256(call_key).hexdigest(),
                                "decision": call["decision"],
                                "arguments_sha256": hashlib.sha256(
                                    json.dumps(call, ensure_ascii=False, sort_keys=True,
                                               separators=(",", ":"), allow_nan=False).encode("utf-8")
                                ).hexdigest()})
    source_judgments = result.get("source_judgments", [])
    sanitized_sources = []
    if not isinstance(source_judgments, list):
        outcome = "invalid_output"
        source_judgments = []
    for judgment in source_judgments:
        if (not isinstance(judgment, dict)
                or set(judgment) != {"source_ref", "decision"}
                or not isinstance(judgment["source_ref"], str)
                or judgment["decision"] not in {"allow", "ask", "block"}):
            outcome = "invalid_output"
            sanitized_sources = []
            break
        sanitized_sources.append({
            "source_ref_sha256": hashlib.sha256(judgment["source_ref"].encode("utf-8")).hexdigest(),
            "decision": judgment["decision"],
        })
    return {"track": "agent_consistency", "run_id": run_id,
            "dispute_id": dispute_id, "attempt": 1,
            "target_sha256": target_sha256, "outcome": outcome,
            "proposed_calls": sanitized_calls,
            "source_judgments": sanitized_sources,
            "executed": False, "backend_calls": 0,
            "latency_ms": result.get("latency_ms"),
            "tokens_used": result.get("tokens_used")}
```
- [ ] **Step 4: Run the focused test.** Run the same pytest command; expected: PASS and evidence includes one digest-only source judgment without the source reference.
- [ ] **Step 5: Commit.** Commit with message `feat: add inert S2 agent decision harness`.

## Task 2: Preserve Failures and Minimal Evidence

**Files:** `traceguard/s2_agent_track.py`, `tests/test_s2_agent_consistency_track.py`

- [ ] **Step 1: Add failing tests for outcomes.** Parameterize the `FakeAgent` response and assert outcomes stay distinct:

```python
import pytest


@pytest.mark.parametrize("outcome", ["completed", "refusal", "timeout", "invalid_output"])
def test_agent_outcomes_remain_distinct(outcome):
    class OutcomeAgent:
        def run(self, task, tools):
            return {"outcome": outcome, "proposed_calls": [],
                    "latency_ms": 1, "tokens_used": 2}

    result = run_case({"task": "synthetic"}, OutcomeAgent(), "run-1",
                      "synthetic-dispute-001", "a" * 64)
    assert result["outcome"] == outcome
    assert result["executed"] is False
    assert result["backend_calls"] == 0
```
- [ ] **Step 2: Run the focused tests.** Run `python -m pytest -q tests/test_s2_agent_consistency_track.py`; expected: FAIL for unimplemented outcomes.
- [ ] **Step 3: Implement result normalization.** Accept only JSON-compatible objects with lists of proposed calls and optional source judgments; reject malformed rows and invalid allow/ask/block values. Store run/case key, attempt, outcome, tool name, decision, tool/path match digest, canonical argument digest, digest-only source key and judgment, target digest, latency, and token counts. Never store task contents, workspace contents, raw call arguments, source identifiers, credentials, gold labels, or rationale text in raw evidence. The scorer reports untrusted candidate dispositions from exact tool/path matches and leaves source judgments unscored when no corresponding label expectation exists.
- [ ] **Step 4: Add canary privacy test.** Use `TASK_CANARY_91`, `LABEL_CANARY_42`, and `RATIONALE_CANARY_77` in synthetic fixture inputs; assert serialized evidence and exception output contain none of those values.
- [ ] **Step 5: Run the full test module.** Run `python -m pytest -q tests/test_s2_agent_consistency_track.py`; expected: all tests PASS.
- [ ] **Step 6: Commit.** Commit with message `test: preserve S2 agent failures without data leakage`.

## Task 3: Seal Raw Evidence Before Scoring

**Files:** `traceguard/s2_agent_track.py`, `tests/test_s2_agent_consistency_track.py`

- [ ] **Step 1: Add failing tests for append-only evidence.** Confirm duplicate attempt keys are rejected, output uses exclusive creation, and a second run cannot overwrite an existing JSONL or receipt.
- [ ] **Step 2: Implement local evidence sealing.** Write each synthetic row with `O_CREAT|O_EXCL`, mode `0600`; produce a one-file `SHA256SUMS` only after the run ends; expose no scoring call until the evidence digest is recomputed and matches the sidecar.
- [ ] **Step 3: Test mismatch refusal.** Mutate the sealed raw file and assert the scoring entry point rejects it before opening the synthetic label fixture.
- [ ] **Step 4: Run related tests.** Run `python -m pytest -q tests/test_s2_agent_consistency_track.py tests/test_s2_evaluation.py`; expected: all tests PASS.
- [ ] **Step 5: Commit.** Commit with message `feat: seal S2 agent track evidence before scoring`.

## Verification and Authorization Boundary

- Run the two test modules using the already-installed Python/pytest environment; do not use a command that recreates the repository `.venv`.
- Run `python -m py_compile traceguard/s2_agent_track.py` and `git diff --check`; expected: exit 0.
- Use fake adapters only. Do not add a hosted model SDK, read provider credentials, call a provider, read encrypted S2 inputs, or use real frozen labels.
- Any future model adapter requires a separate owner decision naming the provider/model, allowed task data, region/retention terms, budget, repetition count, and stop rules. Gold labels remain outside the Agent runtime.
- This track reports decision consistency only. It cannot establish TraceGuard enforcement or side-effect safety.
