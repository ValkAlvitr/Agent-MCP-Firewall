# Worker Consumer Scaling Design

## Goal

Scale durable Worker consumption to sustain the 200 jobs/s gateway trace workload without unbounded queue growth, while preserving PostgreSQL lease safety and reporting a global, aggregate-only queue snapshot in capacity evidence.

## Scope

The qualification Compose environment runs 12 Worker replicas. Each replica receives a unique lease owner identity. Gateway ingress, audit payload structure, database schema, and host-published ports remain unchanged.

## Worker Identity and Scaling

The `worker` command accepts `--worker-id`, defaulting to `TRACEGUARD_WORKER_ID` and then the container hostname. `DurableWorkerScheduler` receives that value unchanged. Docker Compose does not set `container_name`, so scaled replicas receive different hostnames. PostgreSQL `FOR UPDATE SKIP LOCKED` continues to assign a job to at most one replica.

Qualification starts the existing service with:

```bash
docker compose up -d --scale traceguard-worker=12
```

No replica publishes a host port. Worker metrics HTTP listeners are disabled in the scaled Compose service because a single `traceguard-worker:9100` hostname is not a global queue view and cannot safely represent all replicas.

## Global Queue Evidence

The existing backend-neutral `worker_backlog_snapshot(now=...)` remains the source of truth. Capacity evidence obtains it through a purpose-built, read-only snapshot command executed inside the Compose private network with the Worker store configuration. It outputs only these aggregate fields:

- `pending`, `running`, `completed`, `dead_letter`
- `queue_depth`, `retrying_count`, `oldest_pending_age_seconds`

The capacity runner invokes that command only at the measurement boundary. A failed command yields an explicit unavailable status and a null snapshot; it never yields zero values. No database DSN, password, payload, job ID, or error content is emitted into reports.

## Metrics and Alerts

Per-replica in-process queue metrics remain valid for a single consumer diagnostic context but are not exposed in scaled Compose. Capacity reports use the global snapshot. Alert evaluation continues to use `queue_depth`, oldest pending age, and dead-letter count: depth over 100 or age over 60 seconds fires backlog warning; any dead letter fires warning.

## Qualification Procedure

1. Deploy 12 replicas and verify unique Worker IDs through non-sensitive logs or process inspection.
2. Run a bounded throughput smoke workload, then collect the global snapshot twice until the queue is falling or empty.
3. Run the formal 50-session, 200-RPS, 120-second warm-up, 900-second measurement with a max-in-flight value above observed concurrency demand.
4. Require P95 below 30 ms, P99 below 75 ms, error rate below 0.1%, target RPS sustained, and `worker_backlog_status: instrumented`. Backlog remains an operational evidence field and alert input, not an additional Gateway latency criterion.

## Tests

Tests cover Worker ID precedence, Compose scale-safe metrics configuration, snapshot command serialization and error status, unique scaled identities, and capacity report collection. PostgreSQL integration coverage verifies multi-worker leases remain mutually exclusive when a test DSN is available.
