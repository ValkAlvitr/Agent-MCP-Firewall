# Compose Migration Job Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Initialize a fresh PostgreSQL qualification database before Compose application services start.

**Architecture:** A small CLI command owns the migration action. A one-shot Compose service calls the command after PostgreSQL becomes healthy, while Gateway, Control Plane, and Worker require successful completion before starting.

**Tech Stack:** Python 3.11, argparse CLI, PostgreSQL store, Docker Compose.

---

### Task 1: Migration CLI

**Files:**
- Modify: `traceguard/cli.py`
- Modify: `tests/test_cli_store_factory.py`

- [ ] **Step 1: Write the failing tests**

```python
def test_postgres_migrate_applies_and_closes_postgres_store(self):
    store = Mock()
    with patch("traceguard.cli.create_store", return_value=store):
        cli._postgres_migrate(argparse.Namespace())
    store.apply_migrations.assert_called_once_with()
    store.close.assert_called_once_with()

def test_postgres_migrate_rejects_sqlite_store(self):
    with patch("traceguard.cli.parse_store_config", return_value=StoreConfig(backend="sqlite")):
        with self.assertRaises(SystemExit):
            cli._postgres_migrate(argparse.Namespace())
```

- [ ] **Step 2: Verify RED**

Run: `python3 -m unittest tests.test_cli_store_factory -v`

Expected: failures because `_postgres_migrate` and the parser command do not exist.

- [ ] **Step 3: Add the minimal command**

```python
def _postgres_migrate(_args: argparse.Namespace) -> None:
    config = parse_store_config()
    if config.backend != "postgres":
        raise SystemExit("postgres store backend is required")
    store = create_store(config)
    try:
        store.apply_migrations()
    finally:
        store.close()
```

Register `postgres-migrate` with `set_defaults(func=_postgres_migrate)`.

- [ ] **Step 4: Verify GREEN**

Run: `python3 -m unittest tests.test_cli_store_factory -v`

Expected: all tests pass.

### Task 2: Compose Dependency

**Files:**
- Modify: `docker-compose.yml`
- Modify: `tests/test_compose_product.py`

- [ ] **Step 1: Write the failing Compose contract test**

```python
self.assertIn("traceguard-migrate:", compose)
self.assertIn('condition: service_completed_successfully', compose)
self.assertIn('command: ["postgres-migrate"]', compose)
```

- [ ] **Step 2: Verify RED**

Run: `python3 -m unittest tests.test_compose_product -v`

Expected: failure because Compose does not define the one-shot migration service.

- [ ] **Step 3: Add the migration service and dependencies**

The service uses the existing PostgreSQL environment, `postgres_password`
secret, private network, and `postgres: service_healthy` dependency. The
three stateful application services add `traceguard-migrate:
condition: service_completed_successfully`.

- [ ] **Step 4: Verify GREEN**

Run: `python3 -m unittest tests.test_compose_product -v`

Expected: all tests pass.

### Task 3: Runtime Verification

**Files:**
- No source changes.

- [ ] **Step 1: Recreate the disposable stack**

Run:

```bash
TRACEGUARD_POSTGRES_PASSWORD_FILE=/secure/traceguard/postgres-password \
TRACEGUARD_MCP_BACKEND_ENDPOINT=http://host.docker.internal:8089/sse \
TRACEGUARD_HTTP_PORT=9443 \
docker compose -p traceguard-phase6 up -d --build --wait
```

- [ ] **Step 2: Verify schema and health without exposing credentials**

Run `docker compose ps --all`, query only the migration versions using the
PostgreSQL container, and call `curl --fail --insecure
https://127.0.0.1:9443/api/health`.

Expected: all services healthy, schema versions present, and HTTPS returns
success.
