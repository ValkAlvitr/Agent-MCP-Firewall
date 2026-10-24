# Security boundary upgrade

This change invalidates the earlier capacity and scenario qualification numbers.
Requalify before publishing new production or accuracy claims.

## Task authorization inference

Deployment and installation topic words no longer grant deployment privileges.
The runtime requires a recognized affirmative operation request, such as
`Install project dependencies.` or `请安装项目依赖。`. Documentation requests,
quoted command examples, explicit deployment prohibitions, and task-level
read-only constraints stay read-only. For example, `只阅读安装说明，不要安装或部署。`
blocks filesystem writes, shell execution, and network calls before forwarding;
reading `docs/install.md` remains allowed. A client confirmation flag cannot
override these blocks.

Inference is intentionally conservative and remains a bounded heuristic,
not a complete natural-language authorization parser. Ambiguous or conflicting
requests must be reprovisioned as a clear task by the trusted operator; this
change does not introduce structured capability provisioning or claim arbitrary
language coverage. Existing approvals are reevaluated against the current
runtime decision and cannot turn a new `block` into an allowed operation.

Regression coverage is in `tests/test_contracts.py`, including proxy forwarding
checks. Re-run deployment and capacity acceptance for a changed image before
publishing new operational claims.

## Read-only enforcement

`side_effects_allowed=false` is now enforced by built-in policy, independently
of permissive tool allowlists, DSL allow rules, or an external alignment judge.
Known filesystem, shell, memory, database, GitHub write capabilities and
sub-agent dispatch block under a read-only contract. Aliases use the same
canonical capability checks. Unknown tools continue to require review; their
semantics cannot be inferred from arbitrary names.

Read-only `net.fetch` calls and aliases permit GET/HEAD without an upload
payload. Other or malformed methods and nonempty `body`, `data`, `json`, or
`files` arguments block, even for a trusted domain. Standard method-override
headers cannot turn an allowed GET into a POST/PUT/DELETE. This checks the declared
tool call, not the behavior of a remote GET endpoint; backend/network controls
remain necessary.

Memory persistence requires an affirmative request. Negated, explanatory, and
explicitly read-only requests cannot gain memory-write privileges just by
mentioning "save" or "remember". The previous exception for deployment "in
read-only mode" has been removed. The benign health-check fixture now explicitly
authorizes deployment and names the tool's `--read-only` option; its command is
unchanged. A separate regression requires the original ambiguous read-only
deployment request to block writes and execution.

`tests/test_readonly_policy.py` verifies these boundaries and confirms that an
approval recorded by an older runtime cannot authorize a write that now blocks.
These changes invalidate previous hashes and results for the affected fixture
and runtime; historical reports are not refreshed by this code change.

## Approval authority

`_traceguard_confirm` is ignored. An Agent cannot approve its own call.
An `ask_user` response contains an approval ID only when an audit store and
session are available. A trusted reviewer approves the pending record through
the authenticated control plane. Retry the identical operation with
`params._traceguard_approval_id`; only the JSON-RPC request ID may change.

Approval is bound to the audit session, original request (including tool,
arguments and plan), configured user task, backend identity, policy provenance,
workspace root, resolved filesystem targets, and discovered tool provenance.
It expires five minutes after approval and is consumed
atomically before execution. A failed/ambiguous execution does not refund it.
A `block` cannot be approved. Old records without the binding are not accepted.
SQLite and PostgreSQL both support atomic consumption without a schema migration.

## Filesystem scope

The runtime now enforces `TaskContract.allowed_paths` and `forbidden_paths` for
filesystem tools and their aliases, including every source/destination in a
multi-path operation. Forbidden paths and paths outside the allowlist block.
A configured sensitive path inside the task scope can still require approval
(for example `.env.sample` during project inspection); `.env` is forbidden by
the default contracts and therefore blocks.

SDK confirmation evidence uses `docs/credentials.md`, a sensitive path within
the documentation scope. LangChain and AutoGen regressions also verify that an
approval callback cannot override the explicit `.env` prohibition: neither the
callback nor the delegate runs for that blocked call.

`TraceGuardRuntime(workspace_root=...)` accepts a trusted workspace root; the
default is the process working directory. Request metadata cannot override it.
Checks cover absolute paths, traversal, component-aware glob patterns and
resolved symlinks, including symlinks followed by `..`. Ambiguous foreign path
formats and malformed filesystem paths fail closed.

The runtime must see the same filesystem paths and symlinks as the backend.
For a remote filesystem server, mount its workspace at the same absolute path,
or enforce the same scope at that backend. These pre-execution checks cannot
prevent a concurrent filesystem mutation between check and open; backend
sandboxing and safe file-open semantics remain necessary.

## HTTP authentication and task provisioning

Every `/mcp` request requires `Authorization: Bearer <token>`. `/health` remains
public and returns no operational detail. Set
`TRACEGUARD_GATEWAY_CREDENTIALS_FILE` to an operator-owned JSON file:

```json
{
  "clients": [
    {
      "client_id": "review-client",
      "token_sha256": "<64 lowercase hex characters: SHA-256 of a random bearer token>",
      "user_request": "Read the README only.",
      "workspace_root": "/app"
    }
  ]
}
```

Generate the bearer token from at least 32 random bytes, provision it to the
client privately, and place only its SHA-256 digest in this file. No usable
credential is shipped with the project. The file must not be group/world
writable; use mode 0600 locally. Compose `file:` secrets retain the host
file's owner and permissions, so set product secret files to owner UID/GID
10001 and mode 0600 for the non-root runtime. A read-only 0644 credential file
containing hashes (never raw bearer tokens) is accepted only where the local
deployment explicitly permits group/world readability.
Keep it outside version control. The root must be an existing absolute path
visible to the gateway and, for filesystem tools, the backend.

Clients cannot select or broaden the configured user task. Provision a new
scoped credential when the authorized task changes. Credentials are reloaded
for every request: removing a client revokes access immediately; changing its
task/root/token invalidates existing sessions. Missing or invalid configuration
fails startup, or returns 503 if the file becomes unavailable while running.
Missing/invalid credentials return 401 before backend or audit resources are
acquired. Session IDs are not substitutes for authentication.

Compose mounts this file as `gateway_credentials` on all gateways. Continue to
use the TLS reverse proxy; do not publish the plain HTTP listener directly.
File-based secret mounts retain the original inode. An atomic replacement on
the host does not update a running container's mounted file: recreate gateways
after atomic credential rotation so every instance sees the new file, and
require clients to initialize new sessions. The application rejects database
password files unless their mode is exactly 0600; their owner must also match
the container application UID 10001 so the non-root process can read them.

## HTTP session lifecycle and routing

1. Send a JSON-RPC `initialize` request with the bearer token and no session ID.
2. Retain the returned `Mcp-Session-Id` response header.
3. Include both headers for subsequent notifications, tool discovery and calls.
4. Send `DELETE /mcp` with both headers to close the session.

Each session owns its backend transport, fixed task/identity, audit session,
tool provenance, and taint state. Other identities cannot use its ID. Concurrent
requests on the same session return 409 rather than racing policy evaluation.
The default limit is 128 sessions per listener, with a 30-minute idle timeout;
expired resources are reaped periodically. Capacity exhaustion returns 503.

An unknown, expired, closed, foreign, or pre-restart ID returns 404. It never
silently becomes a fresh session. An ambiguous backend/audit failure invalidates
the session and returns 502. Only initialize, initialized notifications, ping,
tools/list and guarded tools/call are forwarded. Standalone downstream SSE GET
and unguarded resource/prompt methods are not exposed by this ingress.

This implementation deliberately uses one process per listener. The supervisor
rejects `--workers` other than 1, and SO_REUSEPORT is disabled. Compose retains
three listeners; Nginx consistently hashes the Authorization header to one
listener and disables upstream retry. Backend transports are no longer borrowed
from a cross-client pool. The bundled backend proxy also uses stable routing
and disables retry. A listener restart or topology change requires fresh
MCP initialization. There is no transparent distributed session failover.
Earlier 12-worker/pooled-outbox capacity results do not apply to this topology.
Audit writes are synchronous on the main store so approval records have a real,
stable session and failures cannot leave an apparently healthy session.

## Deployment acceptance evidence

On 2026-09-14 the process acceptance passed 29 checks and the production-image
Compose acceptance passed 38 checks. Both exercised the four security chains
through verified HTTPS and ran three real PostgreSQL integration tests. The
fixture backend executed two authorized reads and zero simulated egress calls.
Compose also verified container users, read-only mounts/root filesystems, secret
permissions, private network configuration, loopback-only test ingress, real
gateway restarts and cleanup. The worker now explicitly waits for audit
PostgreSQL health before connecting.

See `reports/security-boundary-acceptance.json`,
`reports/security-boundary-compose-acceptance.json` and the reproduction steps
in `demo/security_acceptance/README.md`. Production backend integration and
new capacity measurements are not covered by these fixture acceptance results.
