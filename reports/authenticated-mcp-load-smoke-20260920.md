# Authenticated MCP load smoke — 2026-09-20

The current authenticated gateway passed 32/32 process acceptance checks,
including ten real PostgreSQL integration/contract tests and the new bounded
load smoke. PostgreSQL 16.15, Nginx 1.24.0, verified HTTPS, synchronous audit
writes and actual synthetic file reads were used. Owned services and private
runtime data were removed.

Four MCP sessions sharing one scoped credential performed one warmup read each,
then 25 measured reads each. All 100 measured requests succeeded; all sessions
initialized and closed; the backend ledger recorded exactly 104 reads in the
load phase. P50=31.153 ms, P95=35.953 ms, P99=44.638 ms. The total wall window,
including setup and cleanup, was 0.893 s (112.019 successful measured requests
per wall second). This is a short closed-loop observation, not sustained RPS.

P95 exceeded the historical 30 ms target. This run does not satisfy the old
50-session, 200 RPS, 120-second warmup, 900-second qualification protocol.
One credential hashes to one gateway: this measures a single gateway lane,
not aggregate throughput of three listeners. Docker was unavailable.

The existing `loadtest/run_capacity.py` sends no gateway Authorization or real
MCP session initialization and cannot qualify the upgraded gateway as written.
Use the optional process runner smoke to reproduce this limited measurement:

```bash
python -m demo.security_acceptance.run \
  --pg-bin /path/to/postgresql/16/bin --nginx /path/to/nginx \
  --library-path /path/to/private/libraries --load-smoke \
  --out reports/authenticated-mcp-load-smoke-20260920.json
```

Next steps: implement an authenticated open-loop load driver with provisioned
identities, per-session concurrency control, scheduled/deadline accounting and
longer measurement windows; profile gateway/database latency before the formal
capacity gate. Docker Compose acceptance remains outstanding.

The previously rebuilt dist archive is a frozen earlier artifact; it does not
include this newly added load runner or these measurements. Its historical
checksum remains valid, but it is not the current source snapshot.
