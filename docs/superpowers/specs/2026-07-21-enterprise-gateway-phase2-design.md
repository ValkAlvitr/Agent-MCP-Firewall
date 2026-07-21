# Enterprise Gateway Productization Phase 2 Design

## Goal

Package the existing TraceGuard runtime as a single-host Docker Compose product
with private Gateway, Control Plane, Worker, PostgreSQL, optional Qdrant, and a
TLS reverse proxy. The first implementation must preserve the existing Python
entry points and SQLite development path.

## Service Boundaries

- `reverse-proxy`: the only externally published service; terminates TLS and
  forwards only approved HTTP routes.
- `traceguard-gateway`: protected MCP and SDK/Hook ingress; no policy editing or
  background retry ownership.
- `traceguard-control-plane`: authenticated console, policy workflow, approvals,
  connector inventory, audit search, and health API.
- `traceguard-worker`: durable SOC retry, retention, evidence, backup, and
  Qdrant reconciliation jobs.
- `postgres`: production system of record on the private Compose network.
- `qdrant`: optional private service for RAG workflows.

Gateway, Control Plane, and Worker use one image with distinct commands. The
first release does not add a message queue or multi-host orchestration.

## Configuration And Security

Non-secret configuration is supplied through a checked-in example file and
deployment environment. Passwords, signing keys, and webhook credentials are
mounted as Docker secrets with mode `0600`; no secret is placed in Compose YAML,
logs, reports, or audit details. Services run as non-root users, use read-only
root filesystems where supported, and receive explicit writable mounts only for
database, policy, backup, and bounded log state.

Only the reverse proxy binds a host port. PostgreSQL, Qdrant, and internal
service ports remain private. Resource limits and request/body/connection
limits are explicit in the production profile.

## Health Model

Each service exposes a liveness check that does not require external providers.
Readiness checks validate the dependencies needed for that role:

- Gateway: verified published policy and usable Store connection.
- Control Plane: Store connection and migration state.
- Worker: Store connection and scheduler loop availability.
- PostgreSQL: `pg_isready`.
- Qdrant: optional HTTP health endpoint.

Control Plane outage must not discard a Gateway's last verified policy. Gateway
must fail closed when it has no verified policy or cannot satisfy the explicit
audit failure policy.

## Upgrade And Data Ownership

Persistent volumes are named and service-owned. Startup runs preflight checks,
then migrations; deployment tooling must take a backup before replacement and
verify health after replacement. Rollback must stop the new image before
restoring the previous image and must never silently downgrade schema state.

## Phase 2 Acceptance

The Compose profile must build offline after dependencies are installed, expose
only the reverse proxy, pass service health checks, reject missing secret files,
and demonstrate restart persistence for approvals, published policies, SOC
delivery rows, and Qdrant recovery ledgers. Production capacity and fault
injection remain later validation gates, not claims of this skeleton.
