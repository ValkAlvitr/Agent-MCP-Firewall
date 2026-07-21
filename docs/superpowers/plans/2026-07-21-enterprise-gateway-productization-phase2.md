# Enterprise Gateway Productization Phase 2 Plan

## Goal

Deliver the Docker Compose production skeleton described in the Phase 2 design.

### Task 1: Define container entry points

- Add one production `Dockerfile` with a non-root runtime user.
- Add explicit `gateway`, `control-plane`, and `worker` CLI commands.
- Add liveness/readiness endpoints and bounded startup error handling.
- Add unit tests for command selection and health semantics.

### Task 2: Add production Compose profiles

- Add `docker-compose.yml` for reverse proxy, Gateway, Control Plane, Worker,
  PostgreSQL, and optional Qdrant.
- Keep all internal services on a private network; publish only proxy TLS/HTTP.
- Add named volumes, resource limits, read-only roots, writable mount allowlists,
  dependency health conditions, and restart policies.
- Add `.env.example` containing placeholders only and secret-file checks.

### Task 3: Configure reverse proxy and TLS boundary

- Add a minimal reverse proxy configuration with request-size, timeout, and
  connection limits.
- Reject direct internal service exposure in a static Compose contract test.
- Document certificate and secret rotation without committing credentials.

### Task 4: Implement worker scheduling boundary

- Add a durable polling loop for SOC retries, retention, evidence, and Qdrant
  reconciliation.
- Make lease acquisition and completion idempotent through Store methods.
- Add shutdown, retry, and restart tests without introducing a message queue.

### Task 5: Build and health qualification

- Build the image and start the isolated Compose stack.
- Verify health, private networking, migration startup, and persistence after
  service restarts.
- Record safe JSON evidence containing no credentials or raw policy content.

### Task 6: Handoff and release boundary

- Update deployment and handoff documents with prerequisites and residual risks.
- State clearly that capacity, fault injection, backup restoration, and customer
  replay are Phase 3+ qualification work until their evidence exists.
- Run the full test suite and commit the Phase 2 skeleton as one releasable unit.
