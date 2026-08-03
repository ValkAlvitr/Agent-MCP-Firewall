# Compose Migration Job Design

## Goal

Make a fresh Phase 6 PostgreSQL target start reproducibly by applying the
existing immutable TraceGuard migrations before stateful services run.

## Design

Add a `postgres-migrate` CLI command. It constructs the configured durable
store, requires the PostgreSQL backend, applies `PostgresAuditStore`
migrations, and closes the connection. It emits no credential material.

`docker-compose.yml` will add a one-shot `traceguard-migrate` service using
the same image, private network, non-root user, and password-file secret as
the application services. Gateway, Control Plane, and Worker will wait for
that service to complete successfully. The reverse proxy remains dependent on
the Gateway and Control Plane health checks.

## Failure Handling

Migration connection, integrity, or DDL failures produce a nonzero migration
service exit. Compose must therefore not start the stateful application
services. No service will treat a missing or mismatched schema as ready.

## Verification

Unit tests will prove the CLI rejects SQLite configuration, invokes migration
exactly once for a configured PostgreSQL store, and closes it. Compose tests
will assert the migration service and completion dependencies. A disposable
Compose run will verify schema versions and HTTPS health without exposing the
password value.
