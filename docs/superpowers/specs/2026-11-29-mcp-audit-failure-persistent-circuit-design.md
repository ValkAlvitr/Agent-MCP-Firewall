# MCP Audit Failure Persistent Circuit Design

## Problem

The stdio proxy currently opens an in-memory circuit after an MCP backend may
have executed a tool while audit persistence failed. This protects sibling
proxies sharing the same `StdioProxyState`, but a restarted stdio process gets a
new audit session and loses that in-memory state. A caller could then retry a
side effect without knowing whether the original operation completed.

## Goals and boundaries

- Preserve the current in-process fail-closed behavior.
- Persist a small circuit marker outside the audit database so it can be read
  when the audit database is unavailable.
- Bind the marker to the configured audit database and MCP backend identity,
  so unrelated backends and databases remain usable.
- Reject tool calls after restart while a matching marker exists.
- Require an explicit operator action to clear a marker after audit recovery.
- Keep marker contents free of tool arguments, paths, payloads, and returned
  data. Record only schema version, backend/database fingerprints, failure
  category, trace ID, and creation time.
- Fail closed if marker state is malformed, has unsafe filesystem attributes,
  or cannot be checked or persisted when needed.

This does not promise exactly-once execution. It prevents automatic follow-up
calls after uncertainty and requires human reconciliation before resuming.

## Proposed design

Use a sidecar state directory associated with the configured audit database.
The stdio proxy computes a stable backend fingerprint from the MCP server name
and configured backend identity supplied by the launcher. It combines that
with a canonical audit database identity to select one marker. The marker is
created atomically with restrictive permissions, validated as a regular file
owned by the runtime account, and fsynced before the proxy returns the
non-retryable error. The implementation must reject symlinks and unexpected
permissions rather than follow or overwrite them.

At proxy startup, the marker is checked before forwarding MCP tool calls. A
matching marker returns a structured `backend_blocked_after_prior_audit_failure`
error with `backend_executed=false` for this request and `retry_safe=false`.
It also emits a redacted stderr alert. Read-only MCP lifecycle methods may
continue only if they cannot invoke tools or create side effects; tool calls
remain blocked.

When audit persistence fails after backend execution or when execution is
unknown, the proxy writes the marker before returning its existing structured
error. If marker persistence fails too, the current process remains latched,
emits the existing stderr alert, and exits the stdio loop after returning the
error so the host cannot silently continue in a state that cannot survive a
restart. (The exact exit/transport behavior will be verified against MCP
stdio client compatibility.)

Provide an explicit administrative clear operation that requires the resolved
database identity and backend identity, prints the marker metadata before
removal, and refuses broad or wildcard clearing. The operator is responsible
for checking the original side effect and reconciling audit evidence before
clearing. Clearing one backend marker must not clear another.

## Alternatives considered

1. **In-memory session circuit only.** No new filesystem state, but a restart
   loses the protection and permits an unsafe retry.
2. **Backend-scoped persistent sidecar (recommended).** Small implementation,
   survives process restart and database outages; requires explicit recovery
   and careful local filesystem validation.
3. **Independent audit/state service.** Stronger centralized coordination and
   dashboard visibility, but introduces a new service and availability,
   deployment, and authentication requirements beyond this fix.

## Verification

- Fault-inject a real pinned Filesystem MCP side effect followed by audit write
  failure; verify one backend call and a durable marker.
- Recreate the proxy process with a new audit session; verify the same backend
  is blocked before dispatch and its second target is absent.
- Verify a different backend and a different audit database are not blocked.
- Verify explicit clear affects only the selected marker and restores calls
  after audit storage is healthy.
- Reject symlink, malformed, wrong-owner, and unsafe-permission markers without
  dispatching tools.
- Exercise both known backend success plus audit failure and unknown backend
  execution plus audit failure.
- Run stdio proxy, gateway, and cross-MCP regression tests.

## Operational limitation

The persistent marker is local host state. It protects restarts on that host
and filesystem; it does not coordinate multiple hosts unless they share a
trusted state directory with suitable atomicity and locking guarantees. The
first implementation should explicitly support a single host and reject
unsupported shared-state configurations.
