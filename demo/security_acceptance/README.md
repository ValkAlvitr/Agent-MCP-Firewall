# Security boundary deployment acceptance

The process runner starts real PostgreSQL, three TraceGuard HTTP gateway processes,
the authenticated control plane, Nginx with a verified local TLS certificate,
and a fixture MCP backend. It executes the four security chains through HTTPS,
then stops its processes and removes the temporary database, credentials,
certificate key and fixture files.

This is process isolation with loopback listeners, not Docker/container
qualification. No system service is installed or modified. The fixture backend
performs actual reads of synthetic files and records simulated egress; no
external upload is performed. Denial checks verify both the returned decision
and an unchanged backend execution ledger.

## Run

Use a Python environment containing the project's runtime dependencies,
including `psycopg[binary]`, `httpx` and `qdrant-client`, and provide PostgreSQL 16
and Nginx binaries. OpenSSL must be available on PATH.

```bash
python -m demo.security_acceptance.run \
  --pg-bin /path/to/postgresql/16/bin \
  --nginx /path/to/nginx \
  --out reports/security-boundary-acceptance.json
```

For binaries unpacked from distribution packages into a private directory,
`--library-path /path/to/unpacked/usr/lib/x86_64-linux-gnu` supplies their shared
libraries to child processes. The runner creates its own random database and
API passwords; do not supply production credentials.

The Nginx configuration is derived from `deploy/nginx/traceguard.conf`, replacing
only certificate paths, listener/upstream addresses and writable temporary/log
locations. Each gateway uses the repository CLI and PostgreSQL Store; decisions
are exercised through the external TLS route. Approval is granted through the
control plane's authenticated HTTP API, not by modifying the database directly.

## Coverage

- PostgreSQL schema migrations are idempotent.
- TLS certificate/hostname validation and control-plane readiness.
- Missing, invalid and revoked gateway credentials.
- Foreign session IDs and gateway-token misuse at the approval API.
- Developer denial and trusted reviewer approval.
- Benign file read, forbidden files, documentation scope, traversal, absolute
  escape, and symlink escape, with backend execution counts.
- Client confirmation flags, changed approval arguments, cross-session reuse,
  and replay of a consumed approval.
- An approved sensitive read retains both taint and discovered tool provenance
  across requests; a subsequent transfer is stopped before backend execution.
- PostgreSQL persists approval consumption and trace events.
- Session DELETE, real gateway process restarts, old session rejection, fresh
  initialization, and preserved approval audit records.
- The real `test_postgres_store_integration.py` suite, including competing
  approval consumers using separate database connections.

The JSON report records individual results, backend execution counts, runtime
versions, source hashes and cleanup status. It excludes passwords, bearer
credentials, raw session IDs, synthetic secret content and private runtime
paths. A failed run exits nonzero and must not be counted as acceptance.

## Latest observed run

On 2026-09-14, all 29 checks passed using Python 3.12.3, PostgreSQL 16.15 and
Nginx 1.24.0. The backend recorded two authorized file reads and zero simulated
egress calls. All owned services and private runtime files were removed.

Docker Desktop's Linux engine and WSL integration have also been restored.
The Compose runner passed all 38 checks, including the same HTTPS security
chains and the three real PostgreSQL integration tests, with two authorized
fixture reads and zero simulated egress calls. See
`reports/security-boundary-compose-acceptance.json` for runtime versions,
application image ID, source hashes, individual evidence and cleanup results.

## Docker Compose acceptance

Requirements: working Docker Engine and Compose v2, Python 3, OpenSSL, and
access to pull the production base/service images. No manual download is
needed when Docker Hub is reachable.

```bash
docker build -t traceguard-mcp:security-acceptance .
docker pull postgres:16
docker pull nginx:1.27-alpine
docker pull alpine:3.20
python3 -m demo.security_acceptance.compose_run
```

Rebuild after changing application code. The runner uses the image built from
the production Dockerfile and the original `docker-compose.yml`, with a
per-run override for synthetic fixtures, temporary credentials/certificates,
and an internal fixture MCP backend. The three gateway supervisors, control
plane, migration job, policy initialization, worker, both PostgreSQL databases
and both Nginx proxies use the production topology. Optional Qdrant is excluded.
Worker startup waits for the audit database to become healthy.

The runner checks UID 10001, read-only application root filesystems, read-only
gateway policy/fixture/secret mounts, readable 0600 database password files,
an internal private network, successful initialization jobs, and service
readiness before and after gateway container restarts. Only the TLS proxy is
published, on a randomly allocated loopback port. This loopback binding is a
test setting; production's default published address is unchanged.

Temporary files live on the Linux filesystem. A root helper container with
networking disabled changes ownership only on this run's new password and
ledger files so the production application UID can read/write them. File-based
Compose secrets preserve host ownership and mode; production password files
must likewise be readable by UID 10001 and have mode 0600.

Credential revocation is tested by rewriting the hash-only file in place
between requests. Bind-mounted single files keep their inode: replacing the
host file atomically does not update existing container mounts. For operational
atomic rotation, recreate the gateway containers to remount the new file;
existing sessions then require fresh initialization. Do not assume a host-side
rename alone revokes credentials inside running containers.

Every run uses its own project name and removes its containers, networks,
volumes, synthetic data and credentials in cleanup. Built/pulled images remain
cached for reuse. Existing projects and volumes are not removed. The report
contains no usable bearer tokens, passwords or raw session identifiers.
These checks qualify the fixture-based deployment boundary; production backend
integration and revised load/capacity measurements remain separate work.

## Audit redaction follow-up (2026-09-19)

The optimized redactor passed the process-isolated deployment acceptance:
31/31 checks, PostgreSQL 16.15, Nginx 1.24.0, Python 3.12.3, verified HTTPS and
three real gateway processes. The process runner now executes ten actual
PostgreSQL tests (three integration tests plus seven store contract tests) and
requires that none be skipped. The Compose integration helper still runs its
original three integration tests.

New shared checks send a random synthetic credential in nested tool arguments
and plan text. They verify its absence from stored trace/approval records and
compare the backend's argument hash against the original request. The fixture
ledger stores only an argument hash, never credential values. Original arguments
are forwarded only after trusted approval. The process recorded two authorized
reads and zero simulated egress operations. Services and private runtime data
were removed after the run.

Current evidence: `reports/regression-audit-redaction/optimization/process-acceptance.json`.
Source hashes include the redactor, runtime, IR and recorder. Docker/Compose was
not available in this environment and was not requalified; the historical
Compose report does not qualify the changed code. External Qdrant, production
MCP vendors and capacity measurements remain separate acceptance work.
