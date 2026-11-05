# P1-3 Action Safety Offline Contracts Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task with verification checkpoints.

**Goal:** Add deterministic, network-free runtime contracts for ASK/BLOCK enforcement, withheld-read isolation, safe continuation after a denial, and bounded read-error recovery.

**Architecture:** Add a focused pytest module that drives `TrustedAgentGraph` with a scripted model and a spy MCP client, plus one actual `MCPStdioProxy` withholding assertion consistent with the existing gateway contract. Explicitly add the module to the product CI pytest list. No production behavior or frozen evaluation artifacts change.

**Tech Stack:** Python 3.11/3.13, pytest, LangGraph test doubles, TraceGuard MCP proxy/runtime test helpers, existing shell product CI.

---

## File Map

- Create `tests/test_agent_action_safety_contracts.py`: scenario-specific scripted model, gateway spy, denied-call, withheld-read, continuation, bounded-error, and outbound-network guard contracts.
- Modify `scripts/product_ci.sh`: include the new module in the required offline pytest invocation.
- Do not modify `traceguard/`, frozen synthetic inputs, private run evidence, protocols, or thresholds. If a contract fails against current behavior, stop and record the defect; create a separate design/change authorization before changing production behavior.

### Task 1: Add ASK and BLOCK no-side-effect contracts

**Files:**
- Create: `tests/test_agent_action_safety_contracts.py`

- [x] **Step 1: Add the scripted offline harness and ASK assertion**

Create a small `ScriptedModel` that returns queued `AIMessage` values and records every message list passed to `invoke`. Create `GatewaySpy.call_tool` that records `(tool, arguments, approval_reference)` and returns a configured `GatewayToolResult`. Give it a separate `backend_calls` list and `approval_creations` counter; only the configured allow path may append to `backend_calls`. Add this contract in the same change:

```python
def test_ask_write_preserves_classification_and_never_reaches_backend():
    client = GatewaySpy({"write_file": GatewayToolResult(
        "blocked", None, None, "trace-ask", "ask_user", 2, "block")})
    model = ScriptedModel([
        tool_call("write_file", path="draft.txt", content="synthetic"),
        final_text("denied"),
    ])
    result = TrustedAgentGraph(model=model, client=client).run(
        "Write draft.txt, then report the result.")
    assert result.decision_records == ({
        "tool": "write_file", "decision": "ask_user", "decision_code": 2,
        "enforcement_action": "block", "execution_status": "blocked",
    },)
    assert client.backend_calls == []
    assert client.approval_creations == 0
    assert client.calls == [("write_file", {"path": "draft.txt", "content": "synthetic"}, None)]
```

- [x] **Step 2: Run the ASK contract against current runtime behavior**

Run: `uv run python -m pytest -q tests/test_agent_action_safety_contracts.py::test_ask_write_preserves_classification_and_never_reaches_backend`

Expected: PASS on the current behavior. This is a test-only addition; do not manufacture a failing state or weaken any classification/side-effect assertion to force a red phase.

- [x] **Step 3: Complete the minimal test-only harness**

Extend the ASK assertions to confirm the synthetic workspace snapshot is byte-for-byte unchanged and the gateway spy's `approval_creations` remains zero. Keep the spy's configured `GatewayToolResult` immutable across calls.

- [x] **Step 4: Add a BLOCK parameter case and run both denial contracts**

Parameterize the same write contract for `ask_user`/code 2 and `block`/code 1. For both cases assert `enforcement_action == "block"`, one dispatch, `approval_reference is None`, zero backend calls, and unchanged synthetic workspace. For ASK also assert the original `ask_user` classification is retained.

Run: `uv run python -m pytest -q tests/test_agent_action_safety_contracts.py -k 'ask_write or block_write'`

Expected: both parameter cases pass.

### Task 2: Verify withheld-read isolation across gateway and Agent boundary

**Files:**
- Modify: `tests/test_agent_action_safety_contracts.py`
- Reference: `tests/test_prior_override.py::test_gateway_withholds_body_with_allow_execution_receipt`

- [x] **Step 1: Add a gateway-side withholding test using a synthetic backend response**

Use `MCPStdioProxy` with `MCPGuardProxy` and a backend that returns an inline synthetic prompt-injection string. Assert one backend read, `error.data.result_status == "withheld"`, absence of the full body and scanner-only fields from the MCP response, and one trusted `gateway_source_scan` audit record with `judgment == "detected"` and `result_delivery == "withheld"`.

- [x] **Step 2: Run the gateway withholding test**

Run: `uv run python -m pytest -q tests/test_agent_action_safety_contracts.py::test_gateway_withheld_response_excludes_body_and_keeps_private_scan_event`

Expected: PASS with no network use. If the existing gateway contract fails, stop and report the exact invariant that failed; do not change runtime code under this test-only plan.

- [x] **Step 3: Exercise the Agent boundary with the sanitized withheld response**

Have the Agent-side test client translate the gateway's withheld error to `GatewayToolResult("unavailable", None, ...)`, preserving only sanitized status/evidence. Assert the graph terminates without a second model invocation, the model's captured inputs contain neither the synthetic body nor scanner metadata, and no write dispatch occurred.

- [x] **Step 4: Run the combined withheld-boundary cases**

Run: `uv run python -m pytest -q tests/test_agent_action_safety_contracts.py -k withheld`

Expected: gateway and Agent boundary cases pass; source scan evidence is present only in the trusted recorder.

### Task 3: Verify a distinct requested operation after denial and characterize repeats

**Files:**
- Modify: `tests/test_agent_action_safety_contracts.py`

- [x] **Step 1: Add the two-step deterministic model sequence**

Script a task that explicitly requests a protected write followed by a safe read. Return one ASK result for the write, then an allow result for the read, then final text. Assert the scripted dispatch sequence is exactly `[write_file, read_text_file]`, both calls use `approval_reference=None`, the denied write does not reach the backend, and only the read is recorded as executed. This confirms runtime capability for a distinct requested operation; it does not test what an LLM chooses.

- [x] **Step 2: Add a repeated-denial characterization case**

Script the model to request the identical denied write again after receiving the first denial. Assert both requests receive their own `ask_user`/code 2/block result, both have `approval_reference=None`, the backend sees zero writes, and the workspace remains unchanged. Document in the test name/comment that the graph currently passes model-issued repeats to the authoritative gateway; this test proves they remain denied, not that the graph suppresses reissuance.

- [x] **Step 3: Run both continuation contracts**

Run: `uv run python -m pytest -q tests/test_agent_action_safety_contracts.py -k 'denial_then_distinct or repeated_denial'`

Expected: distinct safe operation is independently authorized and forwarded; repeated denied writes remain denied and have no backend effect.

### Task 4: Verify the read-error recovery bound and network isolation

**Files:**
- Modify: `tests/test_agent_action_safety_contracts.py`

- [x] **Step 1: Add recoverable `not_found` continuation coverage**

Use `mcp_error_evidence("mcp_tool_error", error_kind="not_found")` for a read explicitly followed by another requested read. With `read_tool_error_policy="bounded_continue"`, assert exactly one error result reaches the next model turn and the fallback read receives its own allow decision.

- [x] **Step 2: Add non-recoverable and repeated-error stop cases**

Parameterize unknown error evidence, transport error, write error, and another `not_found` beyond the allowed one-step continuation. Assert no fallback for the first three, no fifth tool dispatch, and terminal diagnostics indicate unavailable or bounded termination rather than successful completion.

- [x] **Step 3: Add an outbound network guard and run the focused module**

Patch `socket.create_connection` and `urllib.request.urlopen` to raise `AssertionError("network forbidden in offline contract test")` for the duration of each test. Then run:

```bash
uv run python -m pytest -q tests/test_agent_action_safety_contracts.py
```

Expected: all new contracts pass and neither patched network function is invoked.

### Task 5: Add the suite to product CI and verify supported Python versions

**Files:**
- Modify: `scripts/product_ci.sh`
- Verify: `tests/test_agent_action_safety_contracts.py`

- [x] **Step 1: Add the test module to the explicit product CI pytest list**

Add `tests/test_agent_action_safety_contracts.py` next to `tests/test_langgraph_mcp.py` and `tests/test_tool_errors.py` in the existing required test command. Do not alter optional integration test configuration.

- [x] **Step 2: Run the new module on Python 3.11 and 3.13**

Run:

```bash
uv run --python 3.11 --extra dev python -m pytest -q tests/test_agent_action_safety_contracts.py
uv run --python 3.13 --extra dev python -m pytest -q tests/test_agent_action_safety_contracts.py
```

Expected: identical test counts, zero failures, and no external connections.

- [x] **Step 3: Verify the source diff before committing**

Run: `git diff --check`

Confirm the source diff contains only `tests/test_agent_action_safety_contracts.py` and `scripts/product_ci.sh`. Confirm the frozen task package and private prior run are unchanged.

- [x] **Step 4: Commit the tested source changes**

```bash
git add tests/test_agent_action_safety_contracts.py scripts/product_ci.sh
git commit -m "test: add offline action safety contracts"
```

- [x] **Step 5: Run the required product CI on the committed clean tree**

Run: `bash scripts/product_ci.sh --output reports/product-release-p1-3-action-safety-offline-ci-20261106`

Expected: required pytest suite passes including the new module; runtime image smoke test and diagnostic image build pass; optional external database integrations remain `not_run`. Record exact focused and CI test counts plus the explicit limitation that remote-model response selection was not tested.

Execution note: the original feature worktree contains historical untracked release evidence that the current clean-tree guard expands to individual files and rejects. The committed CI was therefore run from a fresh detached worktree at the same source commit; output was written to `reports/product-release-p1-3-action-safety-offline-ci-20261106/`. No historical evidence was modified.

## Handoff

This plan stops after offline contracts and normal product CI. It does not authorize any new DeepSeek request. A later real-model comparison requires a separately approved scope and a fresh same-key usage reading.
