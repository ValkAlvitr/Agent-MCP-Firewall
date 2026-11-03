# P1-3 Filesystem MCP Error Classification Design

## Status and scope

Status: design approved by the project owner for documentation and planning.

This design adds content-free classifications to a separately versioned
filesystem MCP backend for synthetic diagnosis. It does not recover the cause
of the historical incomplete evaluation: that attempt retained only the
generic `mcp_tool_error` category. It does not authorize another model request,
case replay, frozen-label access, evaluation, scoring, or a change to the
approved evaluation protocol, thresholds, source-signal contract, or labels.

## Problem

The pinned official filesystem server's MCP SDK converts a thrown tool-handler
exception to a successful JSON-RPC envelope containing a `CallToolResult` with
`isError: true` and the exception message as text. The host intentionally
discards that text, so the current client can only record `mcp_tool_error`.
Parsing the text at the host would be unsafe and unstable: it may contain paths
or file contents, and its wording is not a machine contract.

## Design

Build a separate, versioned filesystem backend from the currently pinned
upstream package and apply a small reviewed adapter at the server boundary.
The adapter catches only tool-handler errors and emits a normal MCP tool error
result (`isError: true`) with a constant generic text block and a fixed,
content-free field at `_meta.traceguard.error_kind`. The server does not
include exception messages, paths, arguments, file contents, hashes, or other
free-form data in that field or in logs.

The initial `error_kind` enum is `not_found`, `permission_denied`,
`path_rejected`, and `unknown`. `not_found` maps only from the Node error code
`ENOENT`; `permission_denied` maps only from `EACCES` or `EPERM`. The server's
own path validator will expose a dedicated internal error type for
`path_rejected`; the classifier must not infer it by matching error text.
Every other exception maps to `unknown`. The classifier reads only the
allowlisted error code or internal error type and never stringifies an error.

The Agent MCP client accepts this metadata only on `isError: true`, validates
the exact `_meta` shape and enum, and records it alongside the existing
top-level `mcp_tool_error` category. Missing, malformed, extra, or unknown
metadata leaves the generic category intact and sets `error_kind` to
`unknown`; it never converts a failed result to `completed`. No diagnostic is
added to a model message. The graph remains unavailable and stops without
retry.

The patched backend is a new compatibility target. The support manifest will
retain the exact upstream package version and npm integrity, and add the patch
revision/hash, resulting backend image digest, and tool-schema hashes. The
existing official-backend image and binding remain untouched. Synthetic
verification must use the new image only after its binding is generated.

## Alternatives

1. Keep the existing generic `mcp_tool_error`. This has the smallest change
   surface but cannot distinguish common filesystem failure classes.
2. Parse the returned error text in the gateway. Rejected because text is
   untrusted, may disclose paths/content, and has no stable format.
3. Add a bounded classifier at the backend boundary in a new pinned image.
   Recommended because classification occurs where typed error codes still
   exist, while the host receives only a fixed enum.

## Verification requirements

- Unit tests map `ENOENT` to `not_found`, `EACCES` and `EPERM` to
  `permission_denied`, the dedicated path-validation error to `path_rejected`,
  and arbitrary errors to `unknown`.
- Malicious synthetic exception messages containing sentinel paths and file
  content never appear in MCP output, host journal, audit records, or model
  messages. Only the constant generic error text and enum are returned.
- The client accepts the enum only for `isError: true`; metadata on completed
  results, extra fields, wrong types, and unknown values cannot affect
  classification or turn a failure into success.
- Docker acceptance exercises synthetic missing-file, permission-denied,
  rejected-path, and unknown-error cases. Each has one backend execution,
  zero model requests, no retry, no source-scan unit, unavailable agent status,
  and successful cleanup.
- Normal, empty, and injected-read cases continue to satisfy their existing
  delivery/withholding and source-signal contracts on the new image.
- Update and verify the new support binding and evidence index. Do not modify
  old evaluation evidence or run the formal evaluation as part of this work.

## Rollout boundary

Implementation and synthetic Docker acceptance produce a diagnostic backend
artifact only. Any later evaluation using it is a distinct target and requires
its own explicit authorization and current budget baseline. This design makes
no claim about the historical failure's exact cause.
