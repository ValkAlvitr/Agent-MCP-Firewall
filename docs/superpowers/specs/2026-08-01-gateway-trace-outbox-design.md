# Gateway Trace Outbox Design

## Goal

Remove full trace-event row persistence from the Gateway response critical path while preserving durable, complete, and replayable audit evidence.

## Transaction

For each Gateway request, one PostgreSQL transaction inserts an audit session summary and a worker_jobs row with job type gateway_trace_expand. The job payload contains the complete trace-event sequence. Its idempotency key is the audit session ID, so a retry cannot create a second expansion job.

The Gateway returns success only after that transaction commits. The summary includes request ID, decision, tool, policy version, trace-event count, and a SHA-256 digest of the serialized event payload.

## Worker

The Worker starts a PostgreSQL-backed DurableWorkerScheduler and claims the outbox job under its lease protocol. Each event receives a stable event ID in the outbox payload. The audit_events schema enforces that ID as unique and the Worker inserts with ON CONFLICT DO NOTHING, then marks the job completed. Handler failures retain the payload and use existing retry backoff; unsupported or exhausted jobs become visible dead letters. A crash after inserts but before completion is safe to retry without duplicate event rows.

## Observability

Capacity evidence records real outbox pending, completed, retried, and dead-letter counts. A formal capacity run may pass only when no outbox jobs from its measurement window remain pending or dead-lettered after the defined drain check.

## Validation

Tests cover atomic summary-plus-job creation, idempotent enqueue, worker expansion, duplicate-retry safety, retry persistence, and dead-letter visibility. Capacity qualification still measures the public TLS MCP path and keeps the 50-session, 200-RPS gates.
