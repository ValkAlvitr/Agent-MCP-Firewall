# Enterprise Gateway Productization Phase 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Introduce a production Store boundary and a PostgreSQL implementation with behavioral parity for TraceGuard's durable security state while preserving SQLite for tests and demos.

**Architecture:** Extract a typed Store protocol from the existing `AuditStore` behavior, organize parity tests by security domain, and implement PostgreSQL behind an explicit factory. Business modules receive a Store instance and remain database-agnostic; SQLite remains the default unless a PostgreSQL DSN is explicitly configured.

**Tech Stack:** Python 3.10+, `typing.Protocol`, SQLite, PostgreSQL 16, `psycopg` 3, `unittest`, Docker Compose for integration tests.

---

## Productization Roadmap

This phase is the first of six independently releasable productization phases:

1. Store abstraction and PostgreSQL parity.
2. Docker Compose Gateway, Control Plane, Worker, reverse proxy, and health model.
3. Durable Worker scheduling for SOC, retention, evidence, and Qdrant reconciliation.
4. Metrics, structured logs, OpenTelemetry traces, dashboards, and SLO alerts.
5. Backup, restore, migration, upgrade, and rollback automation.
6. Capacity, fault-injection, security, customer replay, and usability qualification.

Each later phase receives its own design refinement and implementation plan.

## File Responsibilities

- `traceguard/store_protocol.py`: public Store protocols grouped by domain.
- `traceguard/store_factory.py`: explicit SQLite/PostgreSQL configuration and construction.
- `traceguard/postgres_store.py`: PostgreSQL implementation and transaction boundaries.
- `traceguard/postgres_schema.py`: versioned PostgreSQL DDL and migration metadata.
- `tests/support/store_contract.py`: reusable backend-neutral Store contract cases.
- `tests/test_store_backends.py`: SQLite and opt-in PostgreSQL contract runners.
- `demo/docker-compose.postgres-test.yml`: isolated PostgreSQL used only by integration tests.

### Task 1: Freeze the Store boundary with contract tests

**Files:**
- Create: `traceguard/store_protocol.py`
- Create: `tests/support/store_contract.py`
- Create: `tests/test_store_backends.py`
- Modify: `tests/support/__init__.py`
- Test: `tests/test_store.py`

- [ ] **Step 1: Add a failing runtime protocol test**

Define domain protocols and a composed Store protocol:

```python
from typing import Protocol, runtime_checkable

class AuthStore(Protocol):
    def count_users(self) -> int: ...
    def get_user(self, user_id: str) -> dict[str, object] | None: ...
    def create_user(self, *, username: str, password: str,
                    role: str = "developer", enabled: bool = True) -> dict[str, object]: ...

class AuditEventStore(Protocol):
    def create_session(self, *, kind: str, name: str, user_request: str = "",
                       metadata: dict[str, object] | None = None) -> str: ...

@runtime_checkable
class TraceGuardStore(AuthStore, AuditEventStore, Protocol):
    def close(self) -> None: ...
```

The final protocol must include every public persistence method currently used
outside `traceguard.store`: auth/session, runtime audit, pending approvals, MCP
server configuration, setup operations, memory source status, policy versions,
policy releases, SOC delivery, and Qdrant recovery ledgers.

- [ ] **Step 2: Verify the protocol test fails**

Run:

```bash
python -m unittest tests.test_store_backends.StoreProtocolTests -v
```

Expected: failure because `traceguard.store_protocol.TraceGuardStore` does not
exist.

- [ ] **Step 3: Implement the protocols and type AuditStore**

Create the protocol file, then add an assertion in the test:

```python
with tempfile.TemporaryDirectory() as directory:
    store = AuditStore(Path(directory) / "audit.db")
    self.assertIsInstance(store, TraceGuardStore)
    store.close()
```

Do not rename `AuditStore` or alter its SQL behavior.

- [ ] **Step 4: Add backend-neutral domain fixtures**

Create a reusable `StoreContractMixin` whose `make_store()` method is supplied
by concrete test classes. Split tests into auth/audit, approval/config, policy,
SOC, and recovery methods so each failure identifies one domain.

- [ ] **Step 5: Run the SQLite contract**

Run:

```bash
python -m unittest tests.test_store tests.test_store_backends.SQLiteStoreContractTests -v
```

Expected: all existing and extracted SQLite contracts pass.

- [ ] **Step 6: Commit the boundary**

```bash
git add traceguard/store_protocol.py tests/support tests/test_store_backends.py tests/test_store.py
git commit -m "refactor: define traceguard store contract"
```

### Task 2: Add explicit Store configuration and factory

**Files:**
- Create: `traceguard/store_factory.py`
- Create: `tests/test_store_factory.py`
- Modify: `traceguard/server.py`
- Modify: `traceguard/cli.py`

- [ ] **Step 1: Write failing configuration tests**

Cover exact accepted configurations:

```python
self.assertEqual(parse_store_config({}), StoreConfig(backend="sqlite", sqlite_path="traceguard.db"))
self.assertEqual(
    parse_store_config({"TRACEGUARD_STORE_BACKEND": "postgres",
                        "TRACEGUARD_POSTGRES_DSN": "postgresql://service@db/traceguard"}),
    StoreConfig(backend="postgres", postgres_dsn="postgresql://service@db/traceguard"),
)
```

Reject unknown backends, blank DSNs, DSNs containing passwords when a password
file is required, and simultaneous SQLite/PostgreSQL settings. Error messages
must not echo DSNs.

- [ ] **Step 2: Verify RED**

Run:

```bash
python -m unittest tests.test_store_factory -v
```

Expected: import failure because `store_factory` does not exist.

- [ ] **Step 3: Implement immutable configuration and factory**

Use:

```python
@dataclass(frozen=True)
class StoreConfig:
    backend: Literal["sqlite", "postgres"]
    sqlite_path: str = ""
    postgres_dsn: str = ""
    postgres_password_file: str = ""
```

`create_store(config)` returns `AuditStore` for SQLite and lazily imports
`PostgresAuditStore` for PostgreSQL. No module reads `.env` files.

- [ ] **Step 4: Route construction through the factory**

Replace direct production construction in CLI/server startup only. Tests and
callers that explicitly inject `AuditStore` remain compatible.

- [ ] **Step 5: Verify default behavior**

Run:

```bash
python -m unittest tests.test_store_factory tests.test_server tests.test_store -v
```

Expected: factory tests pass, the Console remains compatible with injected
SQLite stores, and all existing Store behavior remains green.

- [ ] **Step 6: Commit the factory**

```bash
git add traceguard/store_factory.py traceguard/server.py traceguard/cli.py tests/test_store_factory.py
git commit -m "feat: add explicit store backend factory"
```

### Task 3: Add PostgreSQL schema migration support

**Files:**
- Create: `traceguard/postgres_schema.py`
- Create: `tests/test_postgres_schema.py`
- Modify: `pyproject.toml`

- [ ] **Step 1: Write failing schema tests**

Assert that migrations are ordered, immutable, and cover the durable domains:

```python
self.assertEqual([migration.version for migration in MIGRATIONS], [1])
self.assertIn("create table auth_users", MIGRATIONS[0].sql.lower())
self.assertIn("create table policy_releases", MIGRATIONS[0].sql.lower())
self.assertIn("create table qdrant_recovery_ledgers", MIGRATIONS[0].sql.lower())
self.assertNotIn("drop table", MIGRATIONS[0].sql.lower())
```

- [ ] **Step 2: Verify RED**

Run:

```bash
python -m unittest tests.test_postgres_schema -v
```

Expected: import failure because the migration module does not exist.

- [ ] **Step 3: Add psycopg and versioned DDL**

Add `psycopg[binary]>=3.2,<4` to dependencies. Define immutable migrations and
a `traceguard_schema_migrations(version, sha256, applied_at)` table. Convert
SQLite integer booleans to PostgreSQL boolean, JSON text fields to JSONB, and
timestamps to double precision only where existing code requires epoch values.
Keep IDs as text unless the existing domain contract requires canonical UUID.

- [ ] **Step 4: Implement migration integrity checks**

Before applying a migration, compare its canonical SHA-256 with any stored row.
A version/hash mismatch raises a safe `StoreMigrationError("migration_mismatch")`
without executing later migrations.

- [ ] **Step 5: Run schema tests**

Run:

```bash
python -m unittest tests.test_postgres_schema -v
```

Expected: all migration shape and integrity tests pass.

- [ ] **Step 6: Commit schema support**

```bash
git add pyproject.toml traceguard/postgres_schema.py tests/test_postgres_schema.py
git commit -m "feat: define postgres store schema"
```

### Task 4: Implement PostgreSQL connection and transaction primitives

**Files:**
- Create: `traceguard/postgres_store.py`
- Create: `tests/test_postgres_store_unit.py`

- [ ] **Step 1: Write failing connection-boundary tests**

Inject a connection factory and assert construction, close idempotency,
transaction commit, transaction rollback, and safe error mapping. Use fakes;
do not require a live database for these unit tests.

```python
store = PostgresAuditStore("postgresql://service@db/traceguard", connect=fake_connect)
with store.transaction() as cursor:
    cursor.execute("select 1")
self.assertEqual(connection.commit_count, 1)
```

- [ ] **Step 2: Verify RED**

Run:

```bash
python -m unittest tests.test_postgres_store_unit -v
```

Expected: import failure because `PostgresAuditStore` does not exist.

- [ ] **Step 3: Implement bounded connection handling**

Connect with explicit `connect_timeout`, set application name, disable
autocommit, and serialize migrations with `pg_advisory_xact_lock`. Public
errors expose fixed codes such as `backend_unavailable`, `operation_failed`,
and `migration_mismatch`; they never contain DSNs or SQL values.

- [ ] **Step 4: Implement transaction context management**

Commit exactly once on success, rollback on any exception, and make `close()`
idempotent. Do not retry transactions automatically in this phase.

- [ ] **Step 5: Run unit tests**

Run:

```bash
python -m unittest tests.test_postgres_store_unit -v
```

Expected: all connection and transaction tests pass without Docker.

- [ ] **Step 6: Commit primitives**

```bash
git add traceguard/postgres_store.py tests/test_postgres_store_unit.py
git commit -m "feat: add postgres store transaction boundary"
```

### Task 5: Implement PostgreSQL domain parity

**Files:**
- Modify: `traceguard/postgres_store.py`
- Modify: `tests/support/store_contract.py`
- Modify: `tests/test_store_backends.py`
- Create: `demo/docker-compose.postgres-test.yml`

- [ ] **Step 1: Add the opt-in PostgreSQL contract runner**

Skip unless `TRACEGUARD_TEST_POSTGRES_DSN` is explicitly set. The runner creates
a unique schema name, passes it through PostgreSQL `search_path`, runs one
domain contract class, and drops only that owned schema during cleanup.

- [ ] **Step 2: Run the contract to verify RED**

Run:

```bash
TRACEGUARD_TEST_POSTGRES_DSN='postgresql://traceguard_test@127.0.0.1:55432/traceguard_test' \
python -m unittest tests.test_store_backends.PostgresStoreContractTests -v
```

Expected: failures for unimplemented Store methods after migration succeeds.

- [ ] **Step 3: Implement auth and audit parity**

Implement users, auth sessions/events, runtime sessions/events, scenario
results, and overview queries. Preserve exact return dictionary keys and
ordering guarantees from `AuditStore`.

- [ ] **Step 4: Implement approval, MCP config, and setup parity**

Implement pending approvals, MCP server CRUD/probe results, setup operations,
and memory source statuses. Conditional decisions must use SQL predicates or
row locks so two reviewers cannot both win.

- [ ] **Step 5: Implement policy parity**

Implement policy versions/releases/reviews, distinct reviewer/publisher
enforcement, immutable hashes, and rollback linkage. File publication remains
outside the database transaction and uses the existing atomic file helper;
failed publication must not mark a release published.

- [ ] **Step 6: Implement SOC and Qdrant ledger parity**

Implement idempotent SOC delivery rows and sealed Qdrant recovery ledgers.
Updates use row locks and compare stored commitments before mutation.

- [ ] **Step 7: Run all backend contracts**

Run:

```bash
python -m unittest tests.test_store tests.test_store_backends.SQLiteStoreContractTests -v
TRACEGUARD_TEST_POSTGRES_DSN='postgresql://traceguard_test@127.0.0.1:55432/traceguard_test' \
python -m unittest tests.test_store_backends.PostgresStoreContractTests -v
```

Expected: SQLite and PostgreSQL execute the same domain contracts successfully.

- [ ] **Step 8: Commit parity**

```bash
git add traceguard/postgres_store.py tests/support/store_contract.py tests/test_store_backends.py demo/docker-compose.postgres-test.yml
git commit -m "feat: implement postgres store parity"
```

### Task 6: Verify concurrency and restart behavior

**Files:**
- Create: `tests/test_postgres_store_integration.py`
- Modify: `traceguard/postgres_store.py`

- [ ] **Step 1: Add failing concurrency tests**

Use separate database connections and barriers to exercise two-user creation,
approval races, policy publication races, SOC idempotency races, and Qdrant
ledger updates. Assert one deterministic winner where the domain requires one.

- [ ] **Step 2: Add restart tests**

Close and reopen the Store, then verify pending approvals, published policy,
SOC pending/dead-letter state, and Qdrant pending recovery state survive.

- [ ] **Step 3: Verify RED**

Run:

```bash
TRACEGUARD_TEST_POSTGRES_DSN='postgresql://traceguard_test@127.0.0.1:55432/traceguard_test' \
python -m unittest tests.test_postgres_store_integration -v
```

Expected: at least one race or restart assertion fails before locking and query
semantics are complete.

- [ ] **Step 4: Add exact locking and uniqueness constraints**

Use unique indexes for usernames, idempotency keys, release revisions, and
ledger IDs. Use `select ... for update` for state transitions. Map uniqueness
violations to existing safe domain outcomes rather than exposing SQL errors.

- [ ] **Step 5: Verify GREEN**

Run the integration command three consecutive times. All runs must pass and
leave no owned schemas.

- [ ] **Step 6: Commit concurrency guarantees**

```bash
git add traceguard/postgres_store.py tests/test_postgres_store_integration.py
git commit -m "test: verify postgres store concurrency and restart"
```

### Task 7: Add Phase 1 operational evidence

**Files:**
- Create: `demo/scripts/55_postgres_store_parity.sh`
- Create: `reports/postgres-store-parity.json`
- Modify: `docs/deploy.md`
- Modify: `docs/handoff_record.md`
- Modify: `tests/test_demo_scripts.py`
- Modify: `tests/test_submission_docs.py`

- [ ] **Step 1: Add a failing demo contract test**

Assert the script starts only the isolated PostgreSQL test service, waits on
`pg_isready`, runs both Store contracts, writes a safe JSON summary, and always
removes the Compose project. The report schema is:

```json
{
  "schema_version": "postgres_store_parity.v1",
  "status": "passed",
  "sqlite_contract": "passed",
  "postgres_contract": "passed",
  "migration_count": 1,
  "credential_values_recorded": false
}
```

- [ ] **Step 2: Verify RED**

Run:

```bash
python -m unittest tests.test_demo_scripts.DemoScriptTests.test_postgres_store_parity_demo -v
```

Expected: failure because script/report do not exist.

- [ ] **Step 3: Implement the isolated demo**

Use a unique Compose project name, a temporary password file, loopback-only
port binding, and a cleanup trap. Do not use or read project `.env` files.

- [ ] **Step 4: Document production configuration**

Document backend selection, DSN without password, password-file mounting,
connection timeout, migration behavior, backup prerequisites, and SQLite
fallback scope. Do not claim Phase 2 Compose product deployment is complete.

- [ ] **Step 5: Run Phase 1 verification**

Run:

```bash
bash demo/scripts/55_postgres_store_parity.sh
python -m unittest tests.test_store tests.test_store_factory tests.test_postgres_schema tests.test_postgres_store_unit tests.test_postgres_store_integration tests.test_submission_docs tests.test_demo_scripts
python -m unittest discover -s tests
git diff --check
```

Expected: all tests pass; the report contains no DSN, password, endpoint query,
or raw policy content.

- [ ] **Step 6: Commit Phase 1 evidence**

```bash
git add demo/scripts/55_postgres_store_parity.sh reports/postgres-store-parity.json docs/deploy.md docs/handoff_record.md tests/test_demo_scripts.py tests/test_submission_docs.py
git commit -m "docs: record postgres store parity evidence"
```

## Phase 1 Exit Criteria

- SQLite remains the default and passes all existing tests.
- PostgreSQL passes the same durable-domain Store contracts.
- Concurrency and restart tests pass three consecutive times.
- No credential value appears in configuration errors, reports, logs, or
  committed artifacts.
- The application can select PostgreSQL explicitly without business-layer
  database branches.
- The Phase 1 report is reproducible and documents that the full product
  Compose stack belongs to Phase 2.
