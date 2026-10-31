# Decision and Enforcement Separation

## Purpose

TraceGuard must keep its three-way policy classification while allowing unattended
MCP workflows to proceed without waiting for a person. Under the current default
execution policy, both `block` and `ask_user` deny the current tool call. The
classification remains visible so ASK frequency and causes can be studied later.

This change does not tune or replace policy rules, add reviewer models, or claim
that an agent can authorize its own calls.

## Design

Keep policy classification separate from enforcement:

| Classification | `decision_code` | `enforcement_action` | Backend call |
| --- | ---: | --- | --- |
| `allow` | 0 | `forward` | Forward once |
| `block` | 1 | `block` | Do not forward |
| `ask_user` | 2 | `block` | Do not forward |

`decision` remains the existing string classification. `decision_code` is an
additive machine-readable encoding. `enforcement_action` is authoritative for
execution. For compatibility, existing control-action fields must agree with
the enforcement outcome: an ASK classified call is reported with a blocking
control action while retaining `decision="ask_user"` and `decision_code=2`.

## Execution Paths

Apply the same mapping wherever TraceGuard guards an executable tool call:

- MCP stdio and the shared proxy path return a denial for ASK without creating
  a pending approval, waiting for a reviewer, or accepting an approval retry.
- The HTTP gateway inherits this behavior through its guarded MCP session.
- Agent SDK hooks and framework integrations deny ASK by default; an approval
  resolver must not override the default execution policy.
- Existing BLOCK behavior stays a denial. ALLOW remains the only classification
  that forwards a call.

A denied ASK returns control to its caller as a tool-call error. This lets an
automated agent handle the denial response; it does not guarantee that the
agent will continue or that an alternative call will be safe. Any retry is
evaluated as a fresh call.

## Audit and Evaluation

Persist and expose both the original policy classification and the enforcement
outcome. Tool history and audit events retain `decision` as `ask_user` for ASK,
record `decision_code=2`, `enforcement_action=block`, and record the execution
status as blocked. No approval ID is generated for an automatically denied ASK.

Decision metrics, confusion matrices, and policy explanations continue to
count ASK separately from BLOCK. Operational enforcement metrics count both as
denied calls. Reports must not rewrite ASK into BLOCK when calculating
classification quality.

## Error Handling and Safety

Malformed decisions or missing enforcement metadata fail closed. No execution
path may infer permission from an ASK label, an approval ID supplied by the
caller, or a prior call's result. The backend must receive zero calls for both
ASK and BLOCK. Only ALLOW is forwarded.

The existing human approval endpoints and historical records are outside this
change's automatic tool-call path. New ASK decisions do not enter that workflow.
Any future restoration of human or model-mediated approval requires a separate
design and explicit policy change.

## Verification

Contract tests must cover ALLOW, BLOCK, and ASK across the shared proxy, stdio,
HTTP gateway, and SDK enforcement surfaces. ASK tests assert all of the
following: the classification remains `ask_user`; its code is 2; the
enforcement action is `block`; no backend call occurs; no request waits for
approval; no approval ID is emitted; and the audit record preserves ASK while
marking execution blocked. Existing policy-level and evaluation tests must
continue to show ASK and BLOCK as separate classes.
