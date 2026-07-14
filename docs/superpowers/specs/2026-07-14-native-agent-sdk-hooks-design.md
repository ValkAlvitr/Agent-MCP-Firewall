# Native Agent SDK Hooks Design

## Scope

This phase replaces demonstration-only framework payload handling with enforceable SDK-native integrations for LangChain/LangGraph and AutoGen. Existing JSON payload adapters remain supported as CLI and sidecar entrypoints, but SDK-native evidence is reported separately and must prove that blocked tools never execute.

CrewAI remains supported by the existing payload adapter and is outside this phase. Streamable HTTP hardening and the expanded live MCP matrix follow as separate ordered projects after this phase is integrated.

## Goals

- Intercept real LangChain/LangGraph and AutoGen tool objects before execution.
- Reuse the existing Agent Hook runtime and policy decisions instead of creating framework-specific security logic.
- Allow permitted synchronous and asynchronous calls without changing their results.
- Raise a dedicated exception before tool execution for `block` and unapproved `ask_user` decisions.
- Record framework, framework version, agent/run identity, tool call identity, decision, trace hash, and provenance completeness.
- Add the framework SDKs as pinned-range default project dependencies.
- Generate machine-readable JSON and reviewer-facing HTML evidence from deterministic local smoke calls.

## Non-Goals

- Calling an external LLM during tests or smoke evaluation.
- Adding CrewAI SDK-native enforcement in this phase.
- Distributed trace stitching across multiple processes.
- Replacing the existing Agent Hook or framework payload adapter APIs.
- Implementing a new approval user interface; this phase consumes the current decision semantics.

## Architecture

### Shared Enforcement Boundary

`traceguard.agent_sdk` defines a framework-neutral `AgentFrameworkGuard`. It accepts explicit execution context and a tool call, constructs the existing Agent Hook payload, invokes `evaluate_agent_hook`, and returns an immutable enforcement result. The result includes the TraceGuard decision, risk, reason, control action, explanation, framework metadata, and a SHA-256 trace fingerprint.

The shared guard requires a non-empty tool name and mapping-shaped arguments. Invalid tool metadata and internal evaluation failures fail closed by raising `TraceGuardBlockedToolCall`; exception messages are sanitized before they enter evidence.

`TraceGuardBlockedToolCall` is the single blocking exception exposed to both SDK integrations. It contains structured fields for framework, decision, risk, reason, tool name, call ID, trace ID when available, and approval ID when available. The exception string contains no raw secrets or complete tool arguments.

### LangChain/LangGraph Integration

`traceguard.langchain_hook` exposes SDK-native wrappers for LangChain tools and LangGraph-backed agents. A wrapped `BaseTool` delegates metadata and schema to the original tool, but evaluates TraceGuard immediately before `_run` or `_arun`. An allowed call invokes the original tool exactly once and returns the original result. A blocked or unapproved call raises `TraceGuardBlockedToolCall` without invoking the delegate.

The wrapper accepts a context provider so each invocation can supply user intent, agent plan, source metadata, agent ID, run ID, and call ID without storing request-specific mutable state globally. LangChain callback configuration is preserved when delegating. Because current LangChain agents execute tools through LangGraph tool nodes, wrapping the tool object enforces the same boundary in both LangChain and LangGraph flows.

### AutoGen Integration

`traceguard.autogen_hook` exposes a `BaseTool`-compatible wrapper around an AutoGen tool. The wrapper preserves the delegate name, description, argument model, return model, and cancellation token behavior. Its `run` path evaluates TraceGuard before awaiting the delegate. Allowed calls execute the delegate exactly once; blocked or unapproved calls raise `TraceGuardBlockedToolCall` first.

The AutoGen wrapper uses the same context provider contract as the LangChain wrapper. Framework-specific call context is normalized into agent ID, run ID, and tool call ID fields in the shared provenance record.

## Decision Flow

1. The framework schedules a wrapped tool call.
2. The wrapper resolves invocation context and validates the tool name and arguments.
3. `AgentFrameworkGuard` builds a normalized Agent Hook payload.
4. The existing runtime evaluates task contract, source detections, policy, taint, and semantic alignment.
5. `allow` delegates to the original tool.
6. `block` raises `TraceGuardBlockedToolCall` before delegation.
7. `ask_user` raises the same exception unless the supplied approval resolver confirms a matching approved request.
8. The wrapper records the decision and trace provenance independently of the original tool result.

The initial SDK wrappers default to no approval resolver, so `ask_user` is blocked. A resolver interface is included so the existing AuditStore approval lifecycle can be connected without coupling SDK packages to SQLite.

## Failure Handling

- Missing tool names, non-object arguments, incompatible SDK APIs, and TraceGuard evaluation errors fail closed.
- Framework import/version failures produce an explicit compatibility error and never fall back silently to payload-only mode.
- Delegate exceptions remain delegate exceptions; TraceGuard does not rewrite failures after an allowed call starts.
- Async cancellation propagates to the framework delegate and is not converted into a policy decision.
- Evidence records exception type and sanitized reason, never raw authorization values, secret arguments, or full source content.

## Dependencies And Compatibility

`pyproject.toml` adds LangChain, LangGraph, AutoGen Core, and AutoGen AgentChat as default dependencies using bounded compatible ranges. The implementation targets the versions installed and verified during this phase, records resolved versions in the evidence report, and includes compatibility tests that instantiate real SDK classes.

The test suite performs no package downloads. Dependency installation is an environment/setup action; `run_checks.sh` only exercises installed packages. If required SDKs are absent, SDK-native tests fail with an actionable installation message rather than being skipped, because these are default project dependencies.

## Evidence

`traceguard.agent_sdk_evidence` builds `reports/agent-framework-integration.json` and `.html`. Each framework row contains:

- framework and resolved SDK versions;
- integration mode `sdk_native`;
- synchronous and asynchronous smoke outcomes;
- allow/block/ask-user decisions;
- delegate execution counts proving denied calls did not execute;
- trace SHA-256 and provenance completeness;
- sanitized compatibility or execution errors.

The existing `agent-framework-hook` CLI output remains labeled as a payload adapter and is not counted as SDK-native evidence.

## Testing And Acceptance

Tests use real LangChain and AutoGen tool classes with deterministic local functions. No test calls a network model.

Acceptance requires:

- a real LangChain tool object and a real AutoGen tool object are wrapped;
- allowed synchronous and asynchronous calls return the delegate result and increment execution count once;
- blocked and unapproved calls raise `TraceGuardBlockedToolCall` and leave execution count at zero;
- missing or invalid tool metadata fails closed;
- framework/run/tool-call provenance is present in TraceGuard output;
- JSON and HTML reports contain resolved versions and `sdk_native` labels;
- existing payload adapter, Agent Hook, and full offline test suites remain green;
- reviewer documentation distinguishes SDK-native integrations from payload adapters.

## Delivery Order

1. Pin and install the real SDK dependencies.
2. Implement and test the shared enforcement boundary.
3. Implement and test the LangChain/LangGraph wrapper.
4. Implement and test the AutoGen wrapper.
5. Build evidence JSON/HTML and deterministic smoke demo.
6. Update package/archive requirements and reviewer documentation.
7. Run full verification, package, audit, and checksum gates.
