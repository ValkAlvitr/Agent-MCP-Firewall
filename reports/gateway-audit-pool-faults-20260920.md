# Audit pool fault validation

The process acceptance passed 32/32 checks with a four-connection opt-in pool.
Its real PostgreSQL suite now executes 13 tests: three original integration,
seven store contracts and three pool integration tests, without skips.

New real-database coverage:

- Terminating an idle pooled backend with pg_terminate_backend makes checkout
  fail; the failed connection is discarded and the next lease creates a new one.
- An uncommitted insert is rolled back before the next borrower sees the connection.
- Eight concurrent workers write 24 isolated session/event batches through a
  single-slot pool; all records have the expected session-specific data and
  credential redaction.

A gateway regression additionally checks that audit acquisition failure returns
502 before any backend call, closes the MCP session, and causes subsequent use
of that session ID to return 404.

The 100-request smoke again had zero errors, but P95 was 36.735 ms. Combined
with earlier measurements, a stable P95 below 30 ms has not been demonstrated.
Connection pooling remains disabled by default. Database service-wide restart,
long-duration/open-loop pressure and Docker Compose remain unqualified.

The source and test additions postdate the dist archive; no release rebuild or
external publication was performed. Temporary PostgreSQL, gateways, Nginx and
private runtime files were removed by the acceptance runner.
