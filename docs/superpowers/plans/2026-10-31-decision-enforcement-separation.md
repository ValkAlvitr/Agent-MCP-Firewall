# Decision and Enforcement Separation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Preserve TraceGuard's `allow` / `block` / `ask_user` classifications while making ASK a non-interactive denial in every executable integration.

**Architecture:** Runtime continues producing the existing three-way policy decision. A shared metadata mapping assigns `decision_code` (`allow=0`, `block=1`, `ask_user=2`) and `enforcement_action` (`forward` for ALLOW, `block` for BLOCK and ASK); MCP and SDK boundaries use the enforcement action and preserve the original classification in audit data. Existing policy rules and thresholds do not change.

**Tech Stack:** Python 3.11+, pytest, MCP JSON-RPC proxy, HTTP gateway, Agent SDK hooks, existing SQLite/PostgreSQL audit stores.

---

### Task 1: Central decision metadata contract

**Files:**
- Modify: `traceguard/models.py`
- Modify: `traceguard/explanations.py`
- Create: `tests/test_decision_enforcement.py`

- [ ] **Step 1: Add failing mapping tests**

```python
@pytest.mark.parametrize(
    ("decision", "code", "action", "expected_control_action"),
    [
        (Decision.ALLOW, 0, "forward", "allow"),
        (Decision.BLOCK, 1, "block", "block"),
        (Decision.ASK, 2, "block", "block"),
    ],
)
def test_decision_metadata(decision, code, action, expected_control_action):
    assert decision_code(decision) == code
    assert enforcement_action(decision) == action
    assert control_action(decision) == expected_control_action
```

- [ ] **Step 2: Run the focused tests and confirm the new imports fail**

Run: `python -m pytest tests/test_decision_enforcement.py -q`
Expected: FAIL because the metadata helpers do not exist yet.

- [ ] **Step 3: Add the shared mappings**

Add total mappings next to `Decision` in `traceguard/models.py`:

```python
DECISION_CODES = {
    Decision.ALLOW: 0,
    Decision.BLOCK: 1,
    Decision.ASK: 2,
}

ENFORCEMENT_ACTIONS = {
    Decision.ALLOW: "forward",
    Decision.BLOCK: "block",
    Decision.ASK: "block",
}


def decision_code(decision: Decision) -> int:
    return DECISION_CODES[decision]


def enforcement_action(decision: Decision) -> str:
    return ENFORCEMENT_ACTIONS[decision]
```

Update the existing control-action mapping so ASK reports `block` at the
execution boundary; `decision` and `decision_code` remain the classification.
Use these helpers when building decision explanations so the raw classification
and enforcement outcome are emitted together.

- [ ] **Step 4: Re-run the focused tests**

Run: `python -m pytest tests/test_decision_enforcement.py -q`
Expected: PASS; ASK remains `Decision.ASK`, code 2, action `block`.

- [ ] **Step 5: Commit the metadata contract**

```bash
git add traceguard/models.py traceguard/explanations.py tests/test_decision_enforcement.py
git commit -m "feat: separate policy decisions from enforcement actions"
```

### Task 2: Shared MCP proxy emits denial metadata

**Files:**
- Modify: `traceguard/mcp_proxy.py`
- Test: `tests/test_mcp_proxy.py`

- [ ] **Step 1: Add failing proxy contract assertions**

Extend the existing ASK proxy case to assert:

```python
assert response["decision"] == "ask_user"
assert response["decision_code"] == 2
assert response["enforcement_action"] == "block"
assert response["action"] == "deny"
assert response["control_action"] == "block"
```

Add corresponding assertions for BLOCK (`decision_code=1`) and ALLOW
(`decision_code=0`, `action="forward"`).

- [ ] **Step 2: Run the focused proxy test and confirm ASK still says `pause`**

Run: `python -m pytest tests/test_mcp_proxy.py -q -k ask`
Expected: FAIL because ASK currently maps to `action="pause"` and lacks the
new enforcement metadata.

- [ ] **Step 3: Use the shared mapping in `MCPGuardProxy.guard_tool_call_with_result`**

Replace the inline action dictionary with the helpers from Task 1. Include
`decision_code` and `enforcement_action` in the response while keeping
`decision` equal to the Runtime result. Ensure ASK's control action is `block`.

- [ ] **Step 4: Run proxy tests**

Run: `python -m pytest tests/test_mcp_proxy.py -q`
Expected: PASS; all three classifications remain distinct and enforcement
metadata matches the decision table.

- [ ] **Step 5: Commit the MCP proxy change**

```bash
git add traceguard/mcp_proxy.py tests/test_mcp_proxy.py
git commit -m "feat: deny ASK decisions in the MCP proxy"
```

### Task 3: stdio denies ASK without approval state

**Files:**
- Modify: `traceguard/mcp_stdio.py`
- Test: `tests/test_mcp_proxy.py`
- Test: `tests/test_store.py`

- [ ] **Step 1: Add failing stdio no-pause test**

Use an ASK-producing request and a counting backend. Assert the JSON-RPC result
is a denial (`-32001`), retains `data.decision == "ask_user"`, has code 2 and
`enforcement_action == "block"`, makes zero backend calls, creates zero pending
approval rows, and records execution status `blocked`.

- [ ] **Step 2: Add failing approved-retry regression test**

Create a pending approval directly in the test store, submit the same ASK call
with its approval ID, and assert the ID cannot forward the call. The response
must remain a denial, the backend call count must remain zero, and the old
approval record must not be consumed by this new ASK request.

- [ ] **Step 3: Run only the new stdio tests and confirm they fail**

Run: `python -m pytest tests/test_mcp_proxy.py -q -k 'ask or approval_retry'`
Expected: FAIL because current stdio handling pauses ASK and consumes approved
pending approvals.

- [ ] **Step 4: Route all non-ALLOW outcomes through the blocked response path**

In `MCPStdioProxy.handle_request`, preserve the guard response's original
`decision`; when it is `ask_user`, record `execution_status="blocked"`, do not
create or consume pending approvals, and return `_blocked_response`. Keep
existing BLOCK handling unchanged. Remove ASK's pending-approval branch from
this executable request path.

- [ ] **Step 5: Re-run stdio and audit tests**

Run: `python -m pytest tests/test_mcp_proxy.py tests/test_store.py -q`
Expected: PASS; ASK is auditable as ASK but behaves as a denial.

- [ ] **Step 6: Commit the stdio behavior**

```bash
git add traceguard/mcp_stdio.py tests/test_mcp_proxy.py tests/test_store.py
git commit -m "feat: deny ASK calls without creating approvals"
```

### Task 4: HTTP gateway inherits ASK denial

**Files:**
- Test: `tests/test_gateway_http.py`
- Modify: `traceguard/gateway_http.py` only if the existing response wrapper
  drops metadata from the shared stdio response.

- [ ] **Step 1: Add an HTTP ASK contract test**

Send an ASK-producing MCP `tools/call` through the authenticated gateway.
Assert the HTTP response contains `decision="ask_user"`, `decision_code=2`,
`enforcement_action="block"`, no approval ID, no pending approval, and no
backend invocation.

- [ ] **Step 2: Run the targeted gateway test and confirm it fails**

Run: `python -m pytest tests/test_gateway_http.py -q -k ask`
Expected: FAIL because the gateway currently exposes the stdio pause response.

- [ ] **Step 3: Preserve shared denial metadata through HTTP**

Keep gateway transport behavior delegated to `MCPStdioProxy`; only copy the
new fields through an HTTP response wrapper if a test proves they are omitted.
Do not implement a second ASK policy in `gateway_http.py`.

- [ ] **Step 4: Re-run gateway tests**

Run: `python -m pytest tests/test_gateway_http.py -q`
Expected: PASS; HTTP clients receive the same ASK denial semantics as stdio.

- [ ] **Step 5: Commit the gateway contract test**

```bash
git add tests/test_gateway_http.py traceguard/gateway_http.py
git commit -m "test: enforce ASK denial through the HTTP gateway"
```

### Task 5: SDK hooks cannot approve ASK by resolver

**Files:**
- Modify: `traceguard/agent_sdk.py`
- Test: `tests/test_agent_sdk.py`
- Test: `tests/test_langchain_hook.py`
- Test: `tests/test_autogen_hook.py`
- Test: `tests/test_crewai_hook.py`

- [ ] **Step 1: Add failing resolver-bypass tests**

For each adapter that accepts `approval_resolver`, supply a resolver returning
`True` for ASK. Assert the delegate is not called and the raised
`TraceGuardBlockedToolCall` retains `decision="ask_user"`, code 2,
`enforcement_action="block"`, and an empty approval ID.

- [ ] **Step 2: Run the focused hook tests and confirm the resolver bypasses ASK**

Run: `python -m pytest tests/test_agent_sdk.py tests/test_langchain_hook.py tests/test_autogen_hook.py tests/test_crewai_hook.py -q -k ask`
Expected: FAIL because a successful resolver currently returns the ASK result
to the caller as approved.

- [ ] **Step 3: Make SDK enforcement follow the central action mapping**

Remove the approval resolver's ability to turn ASK into execution permission.
Add `decision_code` and `enforcement_action` to `AgentSDKEnforcementResult` and
`TraceGuardBlockedToolCall`; populate them from the shared helpers. Framework
wrappers continue raising before calling their delegates for every non-ALLOW
decision.

- [ ] **Step 4: Run SDK and framework hook tests**

Run: `python -m pytest tests/test_agent_sdk.py tests/test_langchain_hook.py tests/test_autogen_hook.py tests/test_crewai_hook.py -q`
Expected: PASS; only ALLOW reaches framework delegates.

- [ ] **Step 5: Commit SDK enforcement changes**

```bash
git add traceguard/agent_sdk.py tests/test_agent_sdk.py tests/test_langchain_hook.py tests/test_autogen_hook.py tests/test_crewai_hook.py
git commit -m "feat: make SDK ASK decisions non-interactive denials"
```

### Task 6: Preserve classification in audit and metrics

**Files:**
- Modify: `traceguard/mcp_stdio.py`
- Modify: `traceguard/metrics.py` only if operational denial counts currently omit ASK
- Test: `tests/test_mcp_proxy.py`
- Test: `tests/test_metrics.py`
- Test: `tests/test_audit_redaction.py`

- [ ] **Step 1: Add failing audit and metrics assertions**

For one ASK call, assert the persisted tool-call event keeps
`decision="ask_user"`, `decision_code=2`, `enforcement_action="block"`, and
`execution_status="blocked"`. Assert decision distribution increments ASK,
not BLOCK, while denied-call totals increment once.

- [ ] **Step 2: Run focused audit and metrics tests**

Run: `python -m pytest tests/test_mcp_proxy.py tests/test_metrics.py tests/test_audit_redaction.py -q -k 'ask or decision'`
Expected: FAIL where a field is absent or ASK is rewritten as BLOCK.

- [ ] **Step 3: Persist classification and outcome independently**

Add the two metadata fields to existing event payloads and tool history without
changing storage schema or rewriting the original decision. Keep redaction
behavior unchanged. Count ASK separately in classification distributions and
count ASK plus BLOCK in enforcement-denial totals.

- [ ] **Step 4: Re-run audit and metrics tests**

Run: `python -m pytest tests/test_mcp_proxy.py tests/test_metrics.py tests/test_audit_redaction.py -q`
Expected: PASS; raw decision histograms remain three-way and enforcement
counts include both denial classes.

- [ ] **Step 5: Commit audit and metrics changes**

```bash
git add traceguard/mcp_stdio.py traceguard/metrics.py tests/test_mcp_proxy.py tests/test_metrics.py tests/test_audit_redaction.py
git commit -m "feat: record ASK classification and denial outcome"
```

### Task 7: Update integration docs and run release gates

**Files:**
- Modify: `README.md`
- Modify: `docs/deploy.md`
- Modify: `docs/design.md`
- Test: existing product CI suite

- [ ] **Step 1: Update user-facing execution semantics**

Document the exact table `allow=0/forward`, `block=1/block`,
`ask_user=2/block`; explain that ASK remains a distinct policy classification,
but executable calls are denied without waiting for a human. Remove claims that
new ASK calls create pending approvals from the default path. Keep historical
approval APIs documented as legacy record-management behavior only.

- [ ] **Step 2: Run focused integration gates**

Run: `python -m pytest tests/test_decision_enforcement.py tests/test_mcp_proxy.py tests/test_gateway_http.py tests/test_agent_sdk.py tests/test_langchain_hook.py tests/test_autogen_hook.py tests/test_crewai_hook.py tests/test_metrics.py tests/test_audit_redaction.py -q`
Expected: PASS.

- [ ] **Step 3: Run product CI**

Run: `bash scripts/product_ci.sh`
Expected: exit 0; all required tests pass. Record the exact collected, passed,
skipped, and failed counts from the CI output.

- [ ] **Step 4: Review the final diff and commit docs**

```bash
git diff --check
git status --short
git add README.md docs/deploy.md docs/design.md
git commit -m "docs: explain default ASK denial behavior"
```

Expected: `git diff --check` passes, no unrelated files are staged, and all
implementation commits are on the isolated decision-enforcement branch.
