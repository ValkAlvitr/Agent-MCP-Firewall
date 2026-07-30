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

The report records workload hash, request count, actual latency percentiles,
error rate, host samples, and the fact that worker backlog is not instrumented
by the current synchronous console. Do not claim backlog compliance until a
real queue-depth metric is exposed by the deployed Gateway.

## Acceptance

- P95 < 30 ms
- P99 < 75 ms
- Error rate < 0.1%
- 50 logical sessions
- 200 requests/s
- 120-second warm-up excluded from measurements
- 900-second measurement window

