# Enterprise Gateway Productization Design

## Product Goal

Turn TraceGuard-MCP from a competition-ready security prototype into a
single-organization, on-premises Agent/MCP security gateway. The first product
release targets Docker Compose installations and supports both transparent MCP
proxy integration and SDK/Hook integration.

The release target is 50 concurrent Agent sessions, a short peak of 200
requests per second, local decision P95 below 30 ms and P99 below 75 ms, less
than 0.1% service error rate, and at least 30 days of audit retention. External
model latency is excluded from the local decision latency objective.

## Architecture

```text
Agent / IDE / MCP Client
        |
   TLS Reverse Proxy
        |
 TraceGuard Gateway
        |
 GuardEvent Pipeline
 detection -> taint -> alignment -> policy
        |
 allow / confirm / block
        |
 MCP Server / Tool / Agent SDK

Control Plane <-> PostgreSQL <-> Worker
                              <-> optional Qdrant
                              <-> SOC receiver
```

The product is a modular single-host stack rather than a distributed
microservice platform. The Gateway, Control Plane, and Worker use one codebase
and one immutable image with separate entry commands.

### Gateway

The Gateway owns MCP stdio/HTTP and SDK/Hook ingress, identity context,
real-time GuardEvent evaluation, approval enforcement, and protected request
forwarding. It does not own policy editing, report generation, or background
retries.

### Control Plane

The Control Plane owns the Console, authentication, RBAC, connector inventory,
policy drafting/review/publishing, pending approvals, audit search, and system
health views. Control-plane failure must not invalidate a previously loaded and
verified published policy.

### Worker

The Worker owns SOC webhook retry/dead-letter processing, Qdrant recovery
reconciliation, retention jobs, evidence generation, and backup orchestration.
Tasks are coordinated through durable PostgreSQL rows. The first release does
not introduce a message queue.

### Data Services

PostgreSQL is the production system of record for users, sessions, audit
events, policy releases, approvals, delivery ledgers, and recovery ledgers.
SQLite remains supported for tests, local development, and demos. Qdrant is an
optional service enabled only for RAG security and recovery workflows.

## Integration Model

MCP proxying is the default low-change integration path. The setup flow imports
existing Claude Desktop, Cursor, or Agent MCP configurations and emits a
protected configuration that routes calls through TraceGuard.

SDK and Hook integrations remain available for applications that can provide
richer agent, run, call, plan, and framework identity. Both ingress paths must
produce the same GuardEvent and use the same detection, taint, alignment,
policy, explanation, and audit pipeline.

## Product Workflows

The installation wizard creates the bootstrap administrator, organization
configuration, TLS configuration, and persistent directories. Operators can
then import MCP configurations, test connectivity, install protected
configurations, and restore the original configuration.

Every protected tool call resolves to allow, confirm, or block. Confirm
decisions create durable approval records and can be retried only against the
same immutable request commitment. Policy changes use the existing separated
draft, review, approval, publication, and rollback workflow.

SOC events use signed webhook delivery with durable retries, idempotency, and
dead-letter status. RAG incidents support verified quarantine, restore, or
deletion with restart-safe reconciliation and replacement-ownership checks.

The Console presents gateway health, request volume, latency, decisions,
policies, approvals, SOC delivery, recovery tasks, and retention status.

## Failure Semantics

- A Gateway without a valid published policy refuses protected traffic.
- If audit persistence is unavailable, high-risk calls fail closed. Low-risk
  behavior is controlled by an explicit, versioned policy setting.
- External alignment failure falls back to the local provider or fails closed,
  according to policy, and records only a safe status code.
- SOC receiver failure does not block the decision path; delivery remains
  durably pending and is retried by the Worker.
- Qdrant failure leaves recovery work pending. Missing confirmation is never
  interpreted as successful quarantine, restore, or deletion.
- Control Plane failure permits the Gateway to continue with its last verified
  policy but disables new approvals and policy changes.
- Restart must preserve approvals, policy versions, SOC delivery state, and
  recovery ledgers without duplicate effects.

## Docker Compose Deployment

The first release contains these services:

- `reverse-proxy`
- `traceguard-gateway`
- `traceguard-control-plane`
- `traceguard-worker`
- `postgres`
- optional `qdrant`
- optional local metrics components

Only the reverse proxy is exposed outside the Compose network. PostgreSQL,
Qdrant, Gateway internals, and Worker endpoints remain private. The reverse
proxy owns TLS termination, request-size limits, connection limits, and
timeouts.

Configuration is supplied through read-only files and environment variables.
Secrets use Docker secrets or files mounted with mode `0600`; they are not
stored in Compose YAML, logs, reports, or audit details. Containers run as
non-root users with read-only root filesystems and explicit writable mounts.
CPU, memory, file descriptor, request-size, and concurrency limits are set in
the deployment profile.

Persistent volumes contain PostgreSQL data, optional Qdrant data, published
policy artifacts, encrypted backups, and controlled logs. Database backups run
daily and retain 30 days by default. Upgrade performs preflight validation, a
backup, database migration, service replacement, health verification, and
rollback on failure.

## Persistence Migration

Introduce a store abstraction with SQLite and PostgreSQL implementations. Both
implementations run the same contract suite for authentication, audit,
approvals, policy releases, SOC delivery, and recovery ledgers. Business logic
must not branch on the selected database.

Migration is incremental: define the contract, add PostgreSQL schema and
queries, verify parity, then switch the Compose production profile. SQLite is
not removed.

## Security Requirements

- Bootstrap credentials must be changed during first-run setup.
- Session tokens are stored only as hashes. Browser sessions use Secure,
  HttpOnly, and SameSite cookies.
- Automation uses short-lived tokens or revocable service accounts.
- Published policy artifacts bind version, SHA-256, reviewer, publisher, and
  approval evidence.
- Credentials and raw sensitive arguments are excluded from logs and audit
  details; hashes, categories, and bounded summaries are preferred.
- Image and dependency scanning is part of release qualification.
- Backups are encrypted and restoration is exercised, not merely documented.
- Audit retention and redacted export are configurable per deployment.

## Validation Program

### Capacity and Latency

Run 50 concurrent Agent sessions and a 200 requests-per-second peak for 15
minutes. Require local decision P95 below 30 ms, P99 below 75 ms, error rate
below 0.1%, bounded queues, and no unbounded audit backlog.

### Fault Injection

Independently stop PostgreSQL, Control Plane, Worker, Qdrant, the SOC receiver,
and the external alignment provider. Verify the declared fail-closed,
degradation, retry, and recovery behavior. Restarts must not duplicate
approvals, deliveries, quarantine, restore, or delete operations.

### Security Testing

Test unauthenticated access, RBAC escalation, SSRF, path traversal, malicious
MCP schemas, oversized requests, slow SSE connections, replay attacks,
credential leakage, policy-signature tampering, and audit-seal tampering. Run
container and dependency vulnerability scans.

### Upgrade and Recovery

Exercise database and service upgrades from the previous release, forced
migration failure with rollback, PostgreSQL backup restoration, optional
Qdrant restoration, and post-restore consistency of policies, approvals, SOC
ledgers, and recovery ledgers.

### Customer Traffic Replay

Replay redacted customer-like sequences for software development, data
analysis, operations, and knowledge-base workloads. Measure benign false
positives, confirmation rate, approval latency, policy tuning effort, and
high-risk false negatives.

### Usability Pilot

Run a pilot with three to five independent teams. Require median installation
under 20 minutes, first protected Agent connection under 15 minutes, more than
80% unassisted task completion, benign false-positive rate below 1%, zero
high-risk false negatives, and median approval handling under two minutes.

## Release Gate

Release requires reproducible reports for all six validation groups, passing
offline and integration tests, verified backup restoration, current archive
and checksums, and documented residual risks. Unit-test count alone is not a
release criterion.

## Non-Goals for the First Release

- Multi-tenant SaaS billing or tenant isolation
- Kubernetes Operator or multi-region high availability
- Enterprise SSO or SAML
- Mandatory external model dependencies
- A distributed message queue
- General microservice decomposition
