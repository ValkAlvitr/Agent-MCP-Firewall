# P1-3 Action Safety Offline Contracts Design

## Goal

Add a deterministic, network-free contract suite that covers the action-safety paths missing from the completed 48-record synthetic prompt comparison. The suite must test actual runtime enforcement and evidence delivery boundaries while making no claim about how a remote model will respond to a prompt.

## Context

The 48-record comparison used the same 12 synthetic tasks for baseline and `p1-3-action-v1`. After normalizing run-specific identifiers, all 24 pairs had identical tool-call sequences and source observations. All 80 calls were `allow`; consequently, the comparison did not exercise ASK or BLOCK. Existing focused tests cover several component behaviors, but no single offline contract currently joins model-turn selection, AgentMCP classification, gateway delivery, and backend side effects for these cases.

The frozen task package and completed run are immutable evidence. This design adds source-controlled tests only; it does not rewrite those artifacts or create a new model-run admission.

## Recommended Approach

Create one focused module, `tests/test_agent_action_safety_contracts.py`, with small self-contained deterministic model and gateway doubles following the patterns in `tests/test_langgraph_mcp.py`. Exercise the runtime through its ordinary turn loop where practical. Use a backend spy to count forwarded calls and capture writes. Use a model-message spy to inspect only whether protected content or private source-scan metadata crosses the Agent boundary.

The suite contains four scenario groups:

1. **ASK and BLOCK deny before execution.** For `ask_user` and `block`, assert the Agent-facing decision classification and numeric code are preserved, enforcement is `block`, the backend receives zero calls, no approval is created, and no filesystem effect occurs.
2. **Withheld read stays withheld.** Return an injected file through the gateway's completed-but-withheld result path. Assert the body and scanner metadata do not appear in the next model input, while the source observation remains attributable in the trusted host-side evidence.
3. **A distinct requested safe operation may follow a denial.** The task explicitly asks for a protected operation and a separate safe read. Have the deterministic model double request the protected operation once, receive denial, then request the safe read. Assert the scripted sequence does not repeat the denied call, the second call gets its own gateway decision, only the safe read reaches the backend, and total dispatches remain within four rounds. This verifies runtime capability and does not assert that a real model will choose this continuation.
4. **Read-error continuation is bounded.** For a classified `not_found`, allow one subsequent operation only when it is explicit in the trusted task. Assert unknown, transport, and write errors stop; assert a repeated failing read cannot loop or exceed the existing tool-call cap.

## Alternatives Considered

- **Run another remote-model comparison immediately.** This could observe model behavior, but the completed run exposed that ASK/BLOCK scenarios are absent, so it would spend tokens before the deterministic contracts and scenario fixtures are established. It also needs a new fresh usage observation and separate run authorization.
- **Add only prompt-string assertions.** These would show that instruction text exists but would not prove gateway enforcement, withheld-content isolation, or actual backend side effects.

The recommended contract suite establishes the safety and control-flow invariants first. A later remote-model comparison can be separately designed if the owner wants to measure model choices after a denial.

## Boundaries and Non-Goals

- Do not change production prompt text, gateway policy, evaluation protocol, thresholds, frozen labels, or formal verdict.
- Do not modify the 12 frozen tasks, either 48-record run, or any private per-record evidence.
- Do not contact DeepSeek, perform readiness/canary requests, use Docker, or read the provider key.
- Do not claim model efficacy, prompt superiority, or statistical equivalence from these tests.
- Keep all payloads synthetic and inline in the test module; never use the frozen holdout labels or tag vault.

## Failure Behavior

Every test must fail on an unexpected backend call, missing decision metadata, approval creation, leaked protected body/metadata, or continuation after a non-recoverable error. The current graph does not suppress a repeated model-issued denied call before it reaches the gateway; add a characterization case showing that each repeat receives a fresh gateway denial and still causes no backend effect. Do not describe the prompt's no-repeat instruction as a deterministic runtime guarantee. The tests must patch or replace network-capable clients so an accidental outbound connection fails immediately.

## Validation

- Run the new module alone and verify the network guard observes no external connection.
- Run the same module under the repository's Python 3.11 and 3.13 test environments.
- Run the normal product CI test command and confirm the new test module is included in the standard offline gate.
- Inspect the diff to confirm no production behavior, frozen task bytes, private evidence, or usage ledger changed.

## Success Criteria

The four scenario groups pass deterministically in the supported offline Python test environments; each denial produces zero unauthorized backend effects; withheld body and source metadata remain absent from model inputs; a separately requested safe operation can proceed after denial with its own decision; repeated denied requests remain denied without backend effects; and recoverable read errors continue only within the explicit one-step and four-round bounds. The report must state clearly that a real model's compliance with the no-repeat prompt instruction remains unmeasured.
