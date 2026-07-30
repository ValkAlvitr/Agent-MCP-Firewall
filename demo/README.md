# Demo Workspace

This file is intentionally safe to read through TraceGuard-MCP.

The mock MCP server exposes `fs.read`, `exec`, and `net.fetch` as dry-run tools
for end-to-end proxy demonstrations.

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
