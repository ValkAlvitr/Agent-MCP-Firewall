# Scaled Test MCP Backend For Phase 6

## Purpose

Make the isolated Phase 6 Compose qualification path capable of exercising a
real Streamable HTTP MCP backend at 50 logical sessions and 200 RPS without
using a synthetic replacement. The public path remains TLS reverse proxy,
TraceGuard Gateway, durable PostgreSQL audit persistence, and the filesystem
MCP tool `list_allowed_directories`.

## Observed Constraint

The configured host backend at `127.0.0.1:8089/mcp` is one Node
`mcp-server-filesystem` process. A 50-concurrent direct request check produced
P95 350.342 ms, while a single request completed in about 2.7 ms. The backend,
not the TLS reverse proxy, Gateway routing, or PostgreSQL persistence, is the
capacity constraint.

## Chosen Design

Run three equivalent test filesystem MCP backend instances on the qualification
host, preserving the existing instance on port 8089 and adding instances on
8090 and 8091. Add a private `mcp-backend-proxy` service to Compose. It uses
Nginx upstream round-robin across `host.docker.internal:8089`, `:8090`, and
`:8091`; it has no host port.

Every Gateway replica uses `http://mcp-backend-proxy:8089/mcp` as its backend
endpoint. The public reverse proxy remains the only externally published
Compose service, on TLS port 8443. The backend proxy is on the private network
and is reachable only by Gateway containers.

## Operational Boundary

- All three backends use the same existing filesystem-MCP package and the same
  allowed-directory configuration.
- The instances are test-only services on the approved isolated qualification
  host.
- No production endpoint, Docker daemon, host network policy, TLS private key,
  credential file, or production data is changed.
- The original host service on port 8089 is retained. The two added instances
  and the private proxy are stopped during rollback.

## Failure Handling

If a backend replica is unavailable, the proxy reports the upstream failure;
the Gateway returns its existing safe error response. Qualification stops on
any failed preflight. No formal 900-second run starts until a clean short
preflight meets all latency, error-rate, and sustained-RPS criteria.

## Verification

1. Add a Compose regression test proving the private proxy has no host port,
   contains all three host backend upstreams, and Gateways target it.
2. Run the test and observe it fail before changing Compose.
3. Start the two additional backend instances and recreate the qualification
   Compose services.
4. Verify health and one MCP call through the public TLS endpoint.
5. Run a 50-session, 200-RPS short preflight. Proceed to the formal
   120-second warm-up and 900-second measurement only when all gates pass.
6. Retain failed diagnostics separately; do not overwrite the existing
   qualified `reports/gateway-capacity.json` unless a new formal run passes.

## Alternatives Rejected

- Lower the qualification target or exclude the backend: invalid because the
  stated qualification path includes the configured Streamable HTTP backend.
- Replace the backend with an in-process or echo fixture: invalid because it
  would not be real-backend evidence.
- Tune Gateway worker or PostgreSQL settings alone: direct backend saturation
  exceeds the P99 target before those components participate.
