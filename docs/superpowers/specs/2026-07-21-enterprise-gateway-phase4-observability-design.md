# Enterprise Gateway Productization Phase 4 Observability Design

## Goal

Provide production-safe metrics, structured logs, traces, dashboards, and SLO
alerts for Gateway, Control Plane, Worker, PostgreSQL, SOC, and Qdrant paths.

## Telemetry Contract

Every request and Worker job emits bounded fields: service, route/job type,
decision/status, result code, duration, retry count, and correlation hash.
Credentials, raw tool arguments, policy contents, DSNs, query strings, and
session tokens are excluded. Cardinality limits are explicit for route, tool,
connector, and error code labels.

Gateway metrics cover request rate, decision distribution, local decision
latency, policy load failures, audit persistence failures, and active sessions.
Worker metrics cover claim rate, lease expiry, retry/dead-letter counts, queue
age, handler duration, and backlog. Store metrics cover connection, migration,
transaction, and query failure classes.

## SLOs And Alerts

The initial targets are local decision P95 below 30 ms, P99 below 75 ms, error
rate below 0.1%, and no unbounded Worker backlog. Alerts fire on sustained SLO
breach, PostgreSQL unavailability, policy verification failure, repeated lease
expiry, and growing dead-letter queues. External model latency is excluded from
local decision latency.

## Export Boundary

The application exposes a private metrics endpoint for the Compose metrics
profile and writes JSON logs to stdout. OpenTelemetry export is optional and
disabled by default; enabling it requires explicit endpoint configuration and
must not make request decisions depend on the collector.

## Acceptance

Tests must verify redaction, bounded labels, histogram quantiles, correlation
propagation, disabled-export behavior, and alert thresholds with deterministic
fixtures. Capacity and fault-injection claims remain separate qualification
artifacts.
