# TraceGuard Productization Handoff

> Historical foundation: this file records the earlier productization implementation and its original verification scope. For the 2026-10-23 workspace, delivery status and enterprise pilot priorities, read [the current handoff](../HANDOFF_2026-10-23.md) and [next steps](enterprise-next-steps-2026-10-23.md). The older test counts below are not a fresh verification of current code.

## Current State

TraceGuard is an on-premises Agent/MCP security gateway prototype with a
production-oriented Compose skeleton. SQLite remains the local default;
PostgreSQL is the explicit production Store backend.

The intended service topology is reverse proxy, Gateway, Control Plane, Worker,
PostgreSQL, and optional Qdrant. Only the reverse proxy publishes a host port.
The image runs as a non-root user and PostgreSQL credentials are mounted as a
Docker secret.

## Implemented

- Store protocol, SQLite parity, PostgreSQL schema/migrations, factory, and
  domain parity.
- PostgreSQL concurrency and restart verification.
- Gateway, Control Plane, Worker service entrypoints and Compose skeleton.
- TLS reverse proxy boundary and private networking.
- Durable Worker jobs with idempotency, leases, retry, dead-letter, and reclaim.
- SOC, Qdrant, retention, evidence, backup, restore, and rollback primitives.
- Bounded metrics, structured log redaction, Prometheus endpoint, and SLO alerts.
- Capacity, security, replay, usability, and release-gate qualification harnesses.

## Verification

- Full suite: 1171 passed, 39 skipped.
- `run_checks.sh`: passed.
- Real PostgreSQL Store contract and restart tests: passed.
- Compose image build and static security boundary: passed.
- Canonical submission archive, audit, and SHA256SUMS: refreshed and verified.

Evidence reports include:

- `reports/postgres-store-parity.json`
- `reports/phase2-compose-build.json`
- `reports/phase3-worker-qualification.json`
- `reports/phase4-observability-qualification.json`
- `reports/phase5-recovery-qualification.json`
- `reports/phase6-qualification-status.json`
- `reports/phase6-local-capacity.json` records a 50-concurrency/200-request
  local synthetic run; it is not a production capacity claim.
- `reports/phase6-security-matrix.json` records six offline security cases; it
  is not a network or container security certification.
- `reports/phase6-customer-replay.json` and
  `reports/phase6-usability-summary.json` are synthetic, redacted harness
  outputs and are not an independent customer pilot.

## Runbook Entry Points

```bash
python -m traceguard.cli console --host 127.0.0.1 --port 8765
python -m traceguard.cli gateway stdio --policy policies/default.yaml
python -m traceguard.cli gateway http <mcp-endpoint> --policy policies/default.yaml
python -m traceguard.cli worker --interval 5
bash demo/scripts/55_postgres_store_parity.sh
```

For Compose, provide a real 0600 PostgreSQL password file, TLS certificate
files under `deploy/tls/`, and `TRACEGUARD_MCP_BACKEND_ENDPOINT`. The current
Compose configuration is a production skeleton, not a claim that all service
handlers are fully deployed.

## Qualification Scope

Phase 6 is `passed` and `release_ready=true` for the isolated Compose TLS
Gateway qualification environment. The committed status explicitly does not
claim general production certification (`production_claimed=false`). Re-run the
capacity, fault, recovery, replay, and usability gates before deploying a
different image, host profile, dependency set, or configuration.
