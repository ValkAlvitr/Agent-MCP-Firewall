# Gateway Capacity Test

This test uses a deterministic synthetic workload against the authenticated
Gateway `POST /api/simulate` endpoint. It does not use production data or
credentials. The primary gate is measured at the Gateway response boundary;
SOC Webhook and MCP transport capacity are separate experiments.

## Prepare

Start the local console with an isolated test database and bootstrap account:

```bash
TRACEGUARD_AUTH_BOOTSTRAP_USERNAME=capacity-admin \
TRACEGUARD_AUTH_BOOTSTRAP_PASSWORD=capacity-test-password \
python -m traceguard.cli console --audit-db data/capacity.db --host 127.0.0.1 --port 8765
```

Generate the reproducible workload:

```bash
python loadtest/generate_capacity_workload.py --out loadtest/capacity_workload.json
```

Run a short smoke test first:

```bash
python loadtest/run_capacity.py --warmup-seconds 2 --duration-seconds 5 --rps 20 \
  --out reports/gateway-capacity-smoke.json
```

Formal run:

```bash
python loadtest/run_capacity.py \
  --sessions 50 --rps 200 --warmup-seconds 120 --duration-seconds 900 \
  --out reports/gateway-capacity.json
```

For a single Worker diagnostic, run the capacity process in the Compose
`private` network and provide its private metrics endpoint:

```bash
python loadtest/run_capacity.py \
  --worker-metrics-url http://traceguard-worker:9100/metrics \
  --out reports/gateway-capacity.json
```

The endpoint is not published to the host. The report records aggregate queue
depth, pending/running/dead-letter counts, retrying jobs, and oldest pending
age only when the scrape succeeds (`worker_backlog_status: instrumented`). A
failed or missing scrape leaves `worker_backlog` null with an explicit status;
it is never treated as zero backlog. Queue evidence does not change the
Gateway P95, P99, error-rate, or target-RPS acceptance gates.

For a scaled Worker deployment, use the global read-only snapshot command
instead of one replica's local metrics endpoint:

```bash
TRACEGUARD_WORKER_BACKLOG_COMMAND='docker compose -p traceguard-requal-scaled-clean exec -T traceguard-worker traceguard worker-backlog-snapshot' \
python loadtest/run_capacity.py --worker-backlog-command "$TRACEGUARD_WORKER_BACKLOG_COMMAND" \
  --max-in-flight 200 --out reports/gateway-capacity.json
```

The command runs inside a private Worker container and returns only aggregate
queue counts and age. It is split into argv and executed without a shell; a
nonzero exit, timeout, malformed JSON, or incomplete snapshot records an
explicit unavailable status rather than a zero backlog.

## Acceptance

- P95 < 30 ms
- P99 < 75 ms
- Error rate < 0.1%
- 50 logical sessions
- 200 requests/s
- 120-second warm-up excluded from measurements
- 900-second measurement window
