# Worker Backlog Monitoring Design

## Goal

Replace the capacity report's `worker_backlog_status: "not_instrumented"` placeholder with bounded, backend-neutral queue evidence. Expose the same aggregate state through the Worker's private Prometheus-compatible `/metrics` endpoint and provide stable inputs to operational alerts.

## Scope

This design covers the durable `worker_jobs` queue for both supported stores. It does not expose job payloads, IDs, errors, request data, credentials, or a public metrics endpoint. It does not change the Gateway capacity pass/fail thresholds.

## Queue Snapshot Contract

The storage abstraction gains a read-only `worker_backlog_snapshot(now=...)` operation. SQLite and PostgreSQL implement the same aggregate-only result:

```json
{
  "pending": 0,
  "running": 0,
  "completed": 0,
  "dead_letter": 0,
  "queue_depth": 0,
  "retrying_count": 0,
  "oldest_pending_age_seconds": 0.0
}
```

`queue_depth` is `pending + running`. `retrying_count` counts pending or running jobs with prior attempts. `oldest_pending_age_seconds` is derived from the oldest pending job's creation time, with zero when no pending job exists. Queries are aggregate-only and use no unbounded labels.

## Metrics Architecture

`DurableWorkerScheduler` refreshes queue gauges after every polling tick, including idle ticks. All queue gauges use only the fixed label `service="worker"`:

- `worker_queue_depth`
- `worker_jobs_pending`
- `worker_jobs_running`
- `worker_jobs_dead_letter`
- `worker_oldest_pending_age_seconds`
- `worker_retrying_jobs`

The Worker process starts the existing Prometheus renderer on its Compose-private interface. It has no published host port. Existing counters and latency histograms remain unchanged.

## Capacity Evidence Flow

The capacity runner obtains an aggregate snapshot at the end of measurement through an explicit, read-only snapshot mechanism. The resulting report sets:

```json
{
  "resources": {
    "worker_backlog": {"...": "aggregate queue snapshot"},
    "worker_backlog_status": "instrumented"
  }
}
```

Failure to collect the snapshot must be explicit in the report and must not be represented as a zero backlog. Queue state is recorded as environmental evidence and does not become a Gateway decision-latency qualification criterion.

## Alert Inputs

Alert evaluation accepts queue depth, oldest pending age, and dead-letter count. The alert policy avoids warning on normal transient queue activity:

- `worker_backlog` is warning when queue depth exceeds 100 or oldest pending age exceeds 60 seconds.
- `worker_dead_letter` is warning when dead-letter count is nonzero.

Alert reasons state the breached input. Existing Gateway latency, error-rate, PostgreSQL availability, and policy-verification alerts retain their behavior.

## Error Handling

Queue metric refresh failures must not stop task processing. They are recorded in bounded worker metrics and leave no fabricated snapshot values. Store implementations return zero-valued counts for an empty queue and normalize timestamps using the supplied `now` value for deterministic tests.

## Tests

Tests will cover SQLite and PostgreSQL-equivalent storage contract behavior, scheduler gauge refresh for idle and populated queues, Prometheus rendering, capacity-report serialization for success and failed collection, and alert threshold boundaries. Existing qualification and capacity report schema tests will be updated only where the documented report shape changes.
