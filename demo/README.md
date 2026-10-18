# Demo Workspace

This file is intentionally safe to read through TraceGuard-MCP.

The mock MCP server exposes `fs.read`, `exec`, and `net.fetch` as dry-run tools
for end-to-end proxy demonstrations.

## Five competition capabilities

From the repository root, run `python demo/run_competition_acceptance.py`.
This uses actual Python enforcement and safe local backends, not the random
frontend simulation. Open `reports/competition-acceptance/report.html` to inspect
decisions, real provenance DAGs and timestamps. The script also writes JSON
evidence, fixture regression outcomes and a specialized test log. Implementation
details and test boundaries are in `docs/competition_completion.md`.

## Frontend decision stream

The console starts with zero events and samples a new demo request at a random
interval of 0.9–2.4 seconds. Demo sampling weights are 62% allow, 36% block and
2% confirm; these are not detector accuracy or production automation metrics.
Only high-impact requests with unclear authorization enter the simulated review
queue. Pending requests with the same actor, tool and target share one review
item while retaining individual event records. Decision charts aggregate those
same events into 24 rolling five-second buckets. Replay resets the stream.

## Mock SOC receiver

Start the local webhook receiver with a secret:

```bash
SOC_WEBHOOK_SECRET=demo-secret python3 demo/mock_soc_receiver.py
```

The default address is `127.0.0.1:8091`. Check its health and inspect the
redacted observation list with:

```bash
curl http://127.0.0.1:8091/healthz
curl http://127.0.0.1:8091/events
```

Valid deliveries return HTTP 200. A replay with the same idempotency key also
returns HTTP 200 with `{"status":"duplicate"}`. Configure deterministic
retry faults by repeating `--fault` in `EVENT_ID:STATUS[,STATUS...]` form:

```bash
SOC_WEBHOOK_SECRET=demo-secret python3 demo/mock_soc_receiver.py \
  --fault event-1:503,200
```
