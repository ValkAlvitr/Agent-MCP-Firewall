# Phase 6 Production Qualification Runbook

## Preconditions

- Use a disposable qualification host and a pinned product image digest.
- Provide a 0600 PostgreSQL password file and TLS certificate/key pair.
- Provide an isolated SOC receiver and optional Qdrant endpoint.
- Capture host CPU, memory, disk, Docker, Python dependency, and image hashes.
- Do not place credentials in command output, reports, or shell history.

## Start And Smoke Test

```bash
export TRACEGUARD_POSTGRES_PASSWORD_FILE=/secure/traceguard/postgres-password
export TRACEGUARD_MCP_BACKEND_ENDPOINT=http://mcp-backend.internal/mcp
docker compose config --quiet
docker compose up -d --wait
curl --fail https://127.0.0.1:8443/api/health
```

Record service health, migration version, and the exact image/configuration
hashes. Verify that PostgreSQL, Qdrant, Gateway, and Worker have no host port
bindings.

## Capacity

Run the target workload with 50 concurrent sessions and a 200 requests/second
peak. Record local decision P50/P95/P99, error rate, Worker backlog, CPU,
memory, and disk. Repeat after warm-up and retain raw load data outside the
committed evidence package; publish only redacted aggregates.

## Fault Matrix

Stop one dependency at a time and verify the declared behavior:

- PostgreSQL: high-risk decisions fail closed; pending jobs recover.
- Control Plane: Gateway keeps its last verified policy; policy changes stop.
- Worker: decisions continue; SOC/Qdrant jobs remain pending.
- Qdrant: recovery remains pending and never reports false success.
- SOC receiver: delivery retries and dead-letters without blocking decisions.
- Alignment provider: local fallback or fail-closed policy is observed.

Restart each service and verify no duplicate approval, delivery, quarantine,
restore, or delete effects.

## Backup And Restore

Create a PostgreSQL backup, verify its manifest and digest, restore into a
disposable target, and compare users, policy releases, approvals, SOC ledgers,
and recovery ledgers. Exercise failed health rollback before touching the live
qualification target.

## Release Decision

Update `reports/phase6-qualification-status.json` only with evidence from the
target image and host. Every required group must be `passed`; `not_run` or
`failed` keeps `release_ready` false. Attach residual risks and an expiration to
any explicit exception.
