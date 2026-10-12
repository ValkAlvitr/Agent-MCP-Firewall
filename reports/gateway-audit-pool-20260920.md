# Optional audit connection pool diagnostic

An opt-in PostgreSQL-only audit connection pool is available through
`TRACEGUARD_AUDIT_POOL_SIZE=4` (0/default disables it, maximum 32 per listener).
It leases connections exclusively, checks reused connections before backend
execution, rolls back residual transactions on return, and discards connections
that fail validation/reset. Pool exhaustion times out after five seconds and
fails the gateway request closed. MCP transports, taints and approvals are not
pooled. All event batches still commit synchronously.

Run the isolated acceptance with `--load-smoke --audit-pool-size 4`.
The real PostgreSQL/Nginx HTTPS test passed 32/32 checks, including ten actual
PostgreSQL integration/contract tests. Four sessions completed 100 measured
requests without errors; the backend execution delta was 104 including warmup.
All test services and private data were removed. Sixty-nine related unit tests
passed, including pool exhaustion, failed checkout/reset, factory failure and
shutdown with a leased connection.

Observed P50=28.225 ms, P95=33.916 ms, P99=35.369 ms. The immediately preceding
no-pool batch run had P95=35.155 ms. These short separate runs show only a modest
observed reduction, not statistically established sustained improvement.
P95 still exceeds 30 ms. This is not production capacity qualification.

Default behavior is unchanged. Enabling the pool consumes up to the configured
connection count per listener. Database credential/DSN rotation requires gateway
restart to retire existing authenticated database connections. Gateway bearer
credential validation and session ownership remain request-scoped.

Docker Compose, prolonged load, and database restart/reconnect under concurrency
remain unqualified. Keep pooling disabled in production until those tests pass.
The dist archive predates this source change and has not been rebuilt.
