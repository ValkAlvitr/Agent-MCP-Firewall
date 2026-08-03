# Gateway Horizontal Capacity Qualification Design

## Goal

Make the deployed TraceGuard TLS MCP Gateway capable of a valid Phase 6
capacity qualification at 50 logical sessions and 200 requests per second.
The measured path is the public TLS `POST /mcp` endpoint, through Nginx,
TraceGuard Gateway, the configured Streamable HTTP MCP backend, and durable
PostgreSQL audit persistence.

## Scope And Non-Goals

The Gateway will run as three identical Compose replicas. This is a capacity
topology change, not a reduction in audit guarantees: every accepted request
must persist its audit session and all produced trace events in one committed
PostgreSQL transaction before the Gateway returns success.

The solution does not make audit writes asynchronous, omit trace events,
publish internal ports, or alter the backend service. Historical
`gateway_capacity_eval.v2` reports are not qualification evidence for this
topology because they do not identify the current TLS MCP target or its audit
semantics.

## Deployment Topology

Compose declares three named stateless Gateway services:
`traceguard-gateway-1`, `traceguard-gateway-2`, and
`traceguard-gateway-3`. Every replica has the existing read-only
published-policy mount, the PostgreSQL secret, private PostgreSQL reachability,
and edge-network reachability to the upstream MCP endpoint. Replicas do not
expose host ports.

Nginx remains the only public service. Its `/mcp` location uses an explicit
round-robin upstream containing the three named Gateway services. Docker
Compose service-name DNS resolves only one scaled replica in this environment,
so a variable DNS upstream is not a valid qualification topology. The proxy
must not use an upstream keepalive pool or force HTTP/1.1 upstream reuse: that
combination serialized requests against the current HTTP listener and
previously caused a latency regression. The Control Plane route and all
private-network boundaries remain unchanged.

## Request And Audit Flow

1. The load generator schedules a JSON-RPC `tools/call` request at its fixed
   planned send time and selects one of 50 stable logical session identifiers.
2. Nginx forwards the TLS request to a healthy Gateway replica.
3. The Gateway applies the published policy, forwards the permitted call to
   the configured Streamable HTTP backend, and records TraceGuard events.
4. The Gateway commits one PostgreSQL transaction containing the audit session
   and all events. It returns a success response only after that commit.
5. The generator records end-to-end latency from planned send time. A dropped,
   failed, or post-window completion is an error.

## Qualification Measurement

The capacity runner must create exactly 50 logical session assignments and
distribute scheduled calls deterministically across them. Warm-up uses the
same concurrent scheduler and target RPS as measurement. The report records
planned, submitted, dropped, completed, and completed-by-deadline counts;
achieved RPS; P95/P99 latency; error rate; and host metrics. Worker backlog is
explicitly reported as `not_instrumented` until a real queue metric exists.

The progression is:

1. Run unit and Compose configuration checks.
2. Run a 20 RPS smoke through `https://127.0.0.1:9443/mcp`.
3. Run a short 200 RPS preflight with the same 50-session workload.
4. Only if the preflight satisfies P95 < 30 ms, P99 < 75 ms, and error rate
   < 0.1%, run 120 seconds of warm-up and 900 seconds of measurement.
5. Save the final report as `reports/gateway-capacity.json` and retain the
   failed single-Gateway diagnostic report as negative evidence.

## Validation

Tests must cover the Nginx dynamic Gateway route and the capacity scheduler's
stable session mapping, concurrent warm-up, scheduled-time latency, and
deadline error accounting. Compose validation must prove that only Nginx
publishes a host port and that a three-replica Gateway deployment remains
healthy. The final report is accepted only if all three stated gates pass.
