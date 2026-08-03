# CrewAI Native Correlation Design

## Goal

Add SDK-native CrewAI tool enforcement and tamper-evident cross-process trace
correlation without changing the existing payload adapter or weakening
fail-closed policy decisions.

## SDK-Native Tool Enforcement

Expose a public wrapper for a CrewAI-compatible callable tool. The wrapper
constructs an `AgentSDKContext` from explicit user intent, agent identity, run
identity, call identity, sources, and taints, then delegates every call to
`AgentFrameworkGuard.evaluate("crewai", ...)` before invoking the wrapped
callable. `allow` invokes exactly once. `ask_user`, `block`, malformed context,
or SDK incompatibility prevents invocation and raises the existing redacted
`TraceGuardBlockedToolCall` failure.

The integration imports CrewAI only at wrapper construction. An unavailable or
incompatible SDK fails closed with a stable, non-sensitive error. No private
CrewAI APIs, monkey patches, or global callbacks are used.

## Cross-Process Correlation

Define an explicit `TraceGuardCorrelationContext` with a UUID trace ID, bounded
parent run/call identifiers, issued-at timestamp, and SHA-256 integrity tag
over canonical JSON. The parent serializes it into one allowlisted environment
variable for an opted-in child process. The child parses, bounds, and verifies
the tag before reusing the trace ID and adds a `cross_process_correlation` trace
node linked to the parent correlation key.

Missing correlation context creates a new local trace. Malformed, expired, or
integrity-mismatched context fails closed before the child tool delegate runs.
The serialized value contains identifiers and hashes only; it never includes
tool arguments, credentials, source content, policy data, or approval state.

## Audit And Tests

The evidence path records framework/runtime provenance plus the correlation node
and edge. Tests cover native allow/block/ask behavior, exactly-once delegation,
SDK import failure, valid parent-child linkage, missing context isolation,
tamper rejection, expiration rejection, and secret-free serialized evidence.
The existing LangChain and AutoGen native evidence remains unchanged; CrewAI is
added as a third SDK-native framework only when its installed version satisfies
the declared project dependency range.
