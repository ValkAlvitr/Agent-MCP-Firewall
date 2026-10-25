# P1-1 Trusted Agent Host Boundary Design

Date: 2026-10-24
Status: Implementation complete (offline regression and harness contract tests green); container acceptance pending execution.
Scope: First enterprise pilot ingress using the existing TraceGuard HTTP MCP gateway.

Implementation plan: [P1-1 task-by-task plan](../plans/2026-10-24-p1-1-trusted-agent-host-boundary.md).

## Goal

Define how a trusted Agent host establishes a client identity, fixed task,
workspace, and operator-controlled tool inventory before an Agent can invoke
an MCP backend through TraceGuard. The boundary must preserve human approval
for sensitive calls and make credential revocation invalidate existing MCP
sessions.

## Chosen approach

The first pilot uses the existing operator-managed Bearer credential mapping.
One credential represents one configured client, one fixed task, and one
absolute workspace root. `client_id` is a service-client identity; it does not
claim to identify an employee. A task or workspace change requires an operator
configuration change and a fresh authenticated session. OIDC/SSO and dynamic
per-user task provisioning remain later integration work.

Alternatives considered:

- A signed, short-lived task grant could carry task-scoped authority across
  processes, but adds signing-key distribution, rotation, expiry, replay, and
  revocation rules before an Agent host has been selected.
- OIDC/SSO could identify employees, but the pilot has no selected issuer,
  tenant, Agent, or claim mapping. Implementing it now would bind the design to
  unverified identity assumptions.

The static Bearer mapping reuses the existing gateway and keeps the first
acceptance focused on execution control. It is an interim service identity,
not a complete enterprise identity solution.

## Trust boundaries

### Operator

The operator controls the credential file, fixed task text, absolute workspace
root, TLS ingress, backend endpoint, and tool-binding manifest. Credential
files must pass the existing owner-controlled file, mode, size, schema, and
duplicate checks. Bearer token values stay in the host's MCP transport
configuration and are not placed in prompts, tool schemas, task text, audit
records, or public evidence.

The tool-binding manifest is loaded from an operator-controlled file and is
matched against the configured MCP backend identity. The current proxy scans
`tools/list` descriptions and records provenance; it does not filter the list
to only manifest-bound names. Unknown or unbound calls cannot be assumed safe.
For the first pilot, the backend must expose only the selected tools, and the
gateway must keep unbound calls out of automatic allow behavior. A remote
description, Agent suggestion, or user-supplied request field cannot install a
binding.

### Agent host and caller

The trusted host authenticates to the HTTP gateway with the configured Bearer
token. Every MCP request body is treated as untrusted input. The gateway ignores
client-supplied identity, task, workspace, tool authorization, approval status,
and runtime scope fields. `Mcp-Session-Id` identifies an authenticated gateway
session and grants no authority by itself.

The Agent is configured to call the TraceGuard MCP endpoint. Network policy
must prevent the Agent process from connecting directly to the protected MCP
backend. A pilot acceptance must verify both forwarding through TraceGuard and
the absence of a direct route; an application-level `block` response alone is
not evidence that a backend side effect did not occur.

### Gateway and runtime

`GatewayCredentials` authenticates each request and maps its token digest to
the immutable `GatewayPrincipal`. At MCP session creation, the gateway binds
the session to that principal, fixed task, and workspace. The runtime evaluates
the original tool call against that task, its workspace path boundaries,
operator policy, and tool bindings. Missing or conflicting authorization
fails closed. Tool bindings identify capability; they do not grant permission.

`TaskScope` remains an in-process runtime value. Its call hash is not a signed,
portable credential, and the gateway never deserializes a `TaskScope` from MCP
request fields. This phase does not add cross-process grants or make a general
natural-language authorization claim.

### Reviewer

An `ASK` result creates a pending approval only when the audit session and store
are available. The gateway does not dispatch the backend call while pending. A
trusted reviewer uses the authenticated control plane to approve or deny it.
Approval remains bound to the existing exact request, audit session, configured
task, backend identity, policy provenance, workspace, resolved filesystem
targets, and discovered tool provenance. It expires after five minutes, is
consumed atomically before execution, and is never refunded after an ambiguous
execution failure. `BLOCK` cannot be overridden by approval or Agent metadata.

## Request flow

1. The MCP transport injects the configured Bearer token over the TLS endpoint.
2. The gateway reloads the operator credential file and authenticates the
   principal before accepting MCP work.
3. `initialize` creates a session bound to that principal. Later requests must
   authenticate as the same principal and present that session ID.
4. The proxy scans `tools/list` descriptions and records tool provenance. The
   pilot backend is separately configured to expose only selected tools;
   scanning descriptions does not filter the inventory.
5. For `tools/call`, the runtime combines the principal's fixed task and
   workspace with the original call, tool bindings, current policy, and
   existing source/taint checks. The first pilot backend exposes only its
   selected tools; `tools/list` scanning alone is not an allowlist.
6. `ALLOW` forwards the original call to the configured backend and records the
   outcome. `ASK` persists an exact pending request and returns without backend
   execution. `BLOCK` returns without backend execution.
7. After reviewer approval, the caller retries the exact operation with its
   approval ID. The current runtime decision is recomputed; a changed argument,
   server, task, workspace, target, or policy binding cannot reuse old approval.

## Revocation and failure behavior

Removing a credential rejects the next request with 401. Changing the task,
workspace, token digest, or client identity invalidates the old session
principal. The implementation must also promptly retire the old in-memory MCP
session and close its backend transport; waiting only for idle-session expiry
is not sufficient for revocation acceptance.

Unreadable or malformed credential configuration fails gateway startup, or
fails a request closed if the file becomes invalid while running. Backend
timeouts, audit failures, changed policy, or incomplete execution outcomes do
not fall back to direct calls, repeat a side effect, or bypass approval.

## Acceptance criteria

- A configured read of a file inside the task workspace is allowed and reaches
  the configured backend.
- A legal write requiring confirmation returns `ASK`; the backend invocation
  count remains zero until a reviewer approves it.
- The approved identical call reaches the backend no more than once; changing
  its arguments, tool server, task, workspace, resolved path, or policy
  invalidates the approval.
- Unbound or unknown tools cannot be automatically forwarded; a backend call
  requires an explicit configured binding and a current `ALLOW`, or a fresh
  reviewer approval where policy returns `ASK`.
- Forged task, identity, scope, or `_traceguard_confirm` values in JSON-RPC
  parameters, headers, tool output, or Agent plan do not grant permission.
- An explicit prohibition, read-only constraint, dangerous command, forbidden
  path remains blocked even when the task mentions it or a reviewer tries to
  approve it. An unknown tool cannot be automatically allowed; it requires a
  fresh review and an operator binding before it is included in the pilot.
- Removing or changing a credential rejects new requests and retires existing
  sessions and their backend resources.
- The isolated Agent host cannot reach the MCP backend except through the
  TraceGuard gateway.
- Audit evidence records client ID, task/session association, normalized
  capability, decision, approval reference, backend identity, and execution
  outcome without recording Bearer values or unnecessary source text.

## Scope exclusions

This design does not select or qualify a real Agent framework or production MCP
server; that is P1-2. It does not implement OIDC/SSO, employee identity claims,
multi-tenant task provisioning, a signed cross-process task grant, arbitrary
natural-language permission parsing, or backend filesystem/egress isolation.
Those remain explicit limitations and must not be represented as completed
enterprise controls.
