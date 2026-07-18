# Authenticated Hosted MCP Evidence Design

## Goal

Add an isolated authenticated Streamable HTTP MCP evidence path that supports
Bearer-authenticated hosted vendors without weakening the existing credential-free
Hosted Streamable HTTP Vendor evaluator or exposing credentials in reports,
traces, logs, tests, or submission archives.

## Scope

This increment delivers the authentication infrastructure and deterministic local
evidence first. A GitHub Hosted MCP smoke target is optional and network-only;
it is skipped when `.env.hosted-mcp` or `GITHUB_MCP_BEARER_TOKEN` is absent and
becomes a hard failure when credentials are present but authentication, policy,
drift, provenance, or cleanup fails.

The existing credential-free `hosted_mcp_targets.v1` manifest and
`hosted_streamable_http_mcp_eval.v1` report remain unchanged. Authenticated
reports use a separate schema and output path.

## Architecture

`traceguard/authenticated_hosted_mcp.py` owns the authenticated manifest,
credential loading, target evaluation, report redaction, and CLI-facing public
API. It reuses the existing MCP probe/evidence contracts and atomic publication
helpers rather than duplicating the hosted evaluator.

`StreamableHTTPBackend` gains a narrow Bearer credential provider. The provider
is invoked for every POST, GET/SSE, DELETE, retry, and session-recovery request.
Sensitive values remain in memory only; request diagnostics and transport
snapshots expose only `auth_configured: true|false` and never a header value.

The authenticated manifest permits only an explicit `auth_profile: bearer_env`
and a validated environment variable reference. It rejects literal token values,
arbitrary headers, cookies, credential objects, endpoint query credentials, and
mutable runtime state. The env file is loaded without shell evaluation and must
be mode `0600`.

## Data Flow

```text
.env.hosted-mcp
      |
      v
strict env loader -> Bearer credential provider -> HTTP transport
                                      |
                                      v
                          policy / trace / drift / provenance
                                      |
                                      v
                    redacted authenticated report pair
```

The deterministic local path uses an authenticated mock server and a fixed
non-production test credential held only by the test process. It validates
Bearer propagation over stateful and stateless flows, SSE reconnect, retry,
DELETE cleanup, safe forwarding, local secret blocking, drift, and provenance.

The optional GitHub path uses a separate manifest and script. It reads only
`GITHUB_MCP_BEARER_TOKEN` from `.env.hosted-mcp`, writes an independent live
report, and is excluded from `run_checks.sh` and offline demos. It never
overwrites deterministic local evidence.

## Failure Model

Failures are mapped to safe stages:

| Stage | Examples |
|---|---|
| `auth_configuration` | Missing file, unsafe mode, invalid variable name, empty token |
| `authentication` | 401/403, rejected Bearer header, invalid auth response |
| `transport_cleanup` | DELETE failure, listener join timeout, adapter close failure |
| `evidence_validation` | Missing tools, wrong decisions, drift, hash, or provenance mismatch |
| `publication` | Atomic JSON/HTML publication or redaction failure |

Missing credentials for the optional live target produce a sanitized `skipped`
row. Once credentials are present, any probe or cleanup failure is a hard
failure. No raw response body, token, Authorization header, session identifier,
event identifier, cookie, endpoint query, or temporary path may enter evidence.

## Evidence and Archive Boundaries

Authenticated reports are published as a JSON/HTML pair with a dedicated schema
and archive group. The group includes implementation, manifest, deterministic
mock/evidence script, and committed local report pair. `.env.hosted-mcp`, any
other secret env file, runtime DB, browser profile, cache, container state, and
temporary files are explicitly excluded.

## Verification

- Unit tests cover env parsing, mode and variable validation, Bearer injection,
  redaction, error stages, and optional skip versus hard-failure semantics.
- Local integration tests cover stateful/stateless mock sessions, SSE resume,
  retries, cleanup, safe/block decisions, drift, and provenance.
- CLI and archive tests assert deterministic JSON/HTML bytes, no credential or
  transport identifier leakage, offline exclusion of the live script, complete
  archive membership, and rejection of secret/runtime state.
- Existing offline tests and demos remain network-free and must stay green.

## Non-Goals

This increment does not implement OAuth negotiation, token refresh, generalized
secret management, multi-user RBAC, or a production GitHub vendor availability
guarantee. Hosted vendor metadata and tool inventories remain mutable evidence.
