# Contest Trusted Context and Approval Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bind user intent, plan, authorization scope, and tool calls to trusted host context, then enforce real allow/confirm/block behavior before backend execution.

**Architecture:** Extend the existing TaskScope and Agent SDK/MCP proxy context flow with authenticated, immutable call bindings. A pending approval is bound to the exact request and is revalidated before a one-time execution.

**Tech Stack:** Python 3.10+, existing Agent SDK hooks, MCP stdio/HTTP gateway, approval store, `unittest`.

---

### Task 1: Bind trusted host context to calls

**Files:**
- Modify: `traceguard/task_scope.py`
- Modify: `traceguard/agent_sdk.py`
- Modify: `traceguard/mcp_stdio.py`
- Test: `tests/test_task_scope_context.py`
- Test: `tests/test_agent_sdk.py`

- [ ] Test missing, malformed, stale, and mismatched session/task bindings; none may be promoted from tool arguments into trusted authorization.
- [ ] Add an immutable context envelope with task ID, session ID, intent, plan, allowed capabilities, parent call, issuer, and integrity binding.
- [ ] Propagate the envelope across child proxy calls and reject altered or replayed bindings.
- [ ] Run SDK, TaskScope, and stdio proxy tests.

### Task 2: Complete the three-state approval lifecycle

**Files:**
- Modify: `traceguard/mcp_stdio.py`
- Modify: `traceguard/gateway_http.py`
- Modify: `traceguard/store.py`
- Test: `tests/test_mcp_proxy.py`
- Test: `tests/test_gateway_http.py`
- Test: `tests/test_store.py`

- [ ] Test pending confirmation does not call backend; approve executes the exact bound call once; deny, timeout, replay, request mutation, or changed task scope executes zero times.
- [ ] Persist approval evidence with decision reason, call digest, task/session binding, expiry, and reviewer identity; never persist secret parameter values.
- [ ] Re-evaluate policy and authorization immediately before approved execution.
- [ ] Run focused API/store tests and verify backend counters for allow/confirm/block cases.

### Task 3: Verify contest policy matrix

**Files:**
- Modify: `policies/default.yaml`
- Modify: `tests/test_competition_requirements.py`
- Modify: `docs/competition_completion.md`

- [ ] Add table-driven cases for sensitive filesystem paths, secret egress, encoded/remote exec, review-only git push, and secret-bearing child dispatch.
- [ ] Add explicit boundary cases for A6 opaque fields and unsupported secret formats; ensure reports identify them as boundaries.
- [ ] Verify confirm cases are approved only after exact-call binding and hard-block rules cannot be downgraded by DSL configuration.
- [ ] Run policy tests, approval tests, and full competition acceptance.
