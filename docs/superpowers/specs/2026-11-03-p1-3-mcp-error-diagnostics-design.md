# P1-3 content-free MCP call diagnostics

The owner requested continuation of the proposed diagnostic work after the
incomplete frozen-v1 attempt. This scope authorizes offline implementation and
synthetic verification only. It does not authorize another model evaluation.

## Design

Add optional `GatewayToolResult.error_evidence` and carry it into the existing
host-side `tool_events[].tool_error`. Keep `last_error` as the legacy transport
summary; do not overload it with application errors. Each unavailable call gets
its own diagnostic, so later calls cannot overwrite earlier error evidence.

Every `traceguard_mcp_call_error.v1` object has five fixed base fields:
`schema_version`, `category`, `http_status`, `jsonrpc_code`, and
`exception_type`. Categories are `transport_error`, `mcp_tool_error`,
`jsonrpc_error`, `invalid_response`, and `invalid_result`. The only conditional
field is optional `error_kind`, which is permitted only when `category` is
`mcp_tool_error`; its enum is `not_found`, `permission_denied`, `path_rejected`,
or `unknown`. A strict validator rejects `error_kind` for every other category
and rejects all other extra fields.

Only transport errors can have HTTP status (integer 100–599) and an allowlisted
exception name; unknown types become `Exception`. Only JSON-RPC errors can have
a standard code (-32700, -32600, -32601, -32602, -32603); other values become
null. Booleans are never numeric statuses/codes. All unused base fields are
null. Out-of-range values, unknown categories/types, and contradictory
combinations are rejected.

Never inspect, stringify, hash, or persist tool error text, exception messages,
arguments, error.data, server-provided request IDs, or arbitrary metadata for
diagnostics. A recognized `error_kind` is diagnostic metadata from the
separately pinned filesystem diagnostic backend; the client extracts it only
from the exact `_meta.traceguard.error_kind` structure and maps absent or
malformed metadata to `unknown`. `isError=true` proves only an MCP application
error; it does not establish ENOENT or any other filesystem cause. Malformed
`isError` values are `invalid_result`. Existing request/session identity fields
provide correlation.

`normalize_tool_event` accepts a diagnostic only with status unavailable and
validates/copies it before journal persistence. The graph still stops on
unavailable before creating a tool message or invoking the model again. No
decision, enforcement, approved protocol/threshold/source-contract bytes,
scoring denominators, retries, provider baseline, or frozen labels change.

Set the frozen runner's stage to `agent_result` after valid accounting and before
checking Agent completion; use `tool_results` for call-status validation. The
original failed attempt stays immutable; new diagnostics cannot recover its
discarded error text retroactively.

## Verification

Client fixtures cover all five categories, malformed results, malicious text,
untrusted codes/types, and stale-state clearing. Runner RPC tests prove
per-call diagnostics survive into the sealed journal and never become model
messages. Frozen-runner tests distinguish accounting from Agent-result stops.
Extend the existing zero-model source acceptance with a scripted Agent reading
a synthetic missing file: require unavailable + mcp_tool_error, one backend
execution, no source-scan unit, zero provider calls, and preserved host journal.
Repeat successful normal/injected reads and both cleanup paths on a newly bound
image. Keep all new artifacts in a fresh release directory.

## Alternatives considered

Reusing `last_error` alone loses per-call evidence and conflates transport and
application failures. Parsing tool error prose could disclose content and infer
an unverified filesystem cause. The fixed per-call projection fits the existing
journal and graph boundary with neither drawback.
