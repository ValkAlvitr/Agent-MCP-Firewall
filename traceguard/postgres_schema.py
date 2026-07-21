"""Immutable PostgreSQL schema migrations for durable TraceGuard state.

This module deliberately contains no connection, environment, or credential
handling. Applying these statements belongs to the PostgreSQL store layer.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Callable, Iterable, Mapping, Sequence


class StoreMigrationError(RuntimeError):
    """Safe failure category for invalid or tampered store migrations."""


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    sql: str
    sha256: str


META_SCHEMA = """
CREATE TABLE IF NOT EXISTS traceguard_schema_migrations (
    version INTEGER PRIMARY KEY,
    sha256 TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
)
""".strip()


def migration_integrity(migration: Migration) -> str:
    """Return the canonical SHA-256 digest of a migration's UTF-8 SQL."""
    return hashlib.sha256(migration.sql.encode("utf-8")).hexdigest()


def _migration(version: int, name: str, sql: str) -> Migration:
    return Migration(version, name, sql, hashlib.sha256(sql.encode("utf-8")).hexdigest())


MIGRATIONS = (
    _migration(
        1,
        "durable_domains",
        """
CREATE TABLE IF NOT EXISTS auth_users (id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL, enabled BOOLEAN NOT NULL, created_at DOUBLE PRECISION NOT NULL);
CREATE TABLE IF NOT EXISTS auth_sessions (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES auth_users(id), expires_at DOUBLE PRECISION NOT NULL, revoked_at DOUBLE PRECISION, last_seen_at DOUBLE PRECISION);
CREATE TABLE IF NOT EXISTS auth_events (id TEXT PRIMARY KEY, event_type TEXT NOT NULL, result TEXT NOT NULL, method TEXT NOT NULL, route TEXT NOT NULL, user_id TEXT NOT NULL, role TEXT NOT NULL, session_id TEXT NOT NULL, detail JSONB NOT NULL);
CREATE TABLE IF NOT EXISTS audit_sessions (id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, user_request TEXT NOT NULL, metadata JSONB NOT NULL);
CREATE TABLE IF NOT EXISTS audit_events (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, payload JSONB NOT NULL);
CREATE TABLE IF NOT EXISTS pending_approvals (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, status TEXT NOT NULL, payload JSONB NOT NULL);
CREATE TABLE IF NOT EXISTS mcp_servers (id TEXT PRIMARY KEY, name TEXT NOT NULL, config JSONB NOT NULL, enabled BOOLEAN NOT NULL);
CREATE TABLE IF NOT EXISTS setup_operations (id TEXT PRIMARY KEY, operation TEXT NOT NULL, status TEXT NOT NULL, detail JSONB NOT NULL);
CREATE TABLE IF NOT EXISTS memory_source_status (source_id TEXT PRIMARY KEY, status TEXT NOT NULL, note TEXT NOT NULL, actor TEXT NOT NULL);
""".strip(),
    ),
    _migration(
        2,
        "policy_and_delivery_domains",
        """
CREATE TABLE IF NOT EXISTS policy_versions (id TEXT PRIMARY KEY, path TEXT NOT NULL, config JSONB NOT NULL, created_at DOUBLE PRECISION NOT NULL);
CREATE TABLE IF NOT EXISTS policy_releases (id TEXT PRIMARY KEY, path TEXT NOT NULL, config JSONB NOT NULL, status TEXT NOT NULL, created_by TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS soc_deliveries (connector_id TEXT NOT NULL, delivery_key TEXT NOT NULL, status TEXT NOT NULL, attempts INTEGER NOT NULL, response_code INTEGER NOT NULL, error TEXT NOT NULL, PRIMARY KEY (connector_id, delivery_key));
CREATE TABLE IF NOT EXISTS qdrant_recovery_ledgers (migration_id TEXT PRIMARY KEY, payload JSONB NOT NULL, state TEXT NOT NULL, updated_at DOUBLE PRECISION NOT NULL);
""".strip(),
    ),
)


def verify_migration_integrity(migrations: Iterable[Migration] = MIGRATIONS) -> None:
    """Validate migration order and stored hashes without exposing SQL details."""
    records = tuple(migrations)
    versions = [migration.version for migration in records]
    if versions != sorted(versions) or len(versions) != len(set(versions)):
        raise StoreMigrationError("migration version integrity failure")
    for migration in records:
        if migration_integrity(migration) != migration.sha256:
            raise StoreMigrationError("migration integrity failure")


def _applied_hashes(records: Iterable[Sequence[object] | Mapping[str, object]]) -> dict[int, str]:
    hashes = {}
    for record in records:
        if isinstance(record, Mapping):
            version = record["version"]
            sha256 = record["sha256"]
        else:
            version, sha256 = record[:2]
        hashes[int(version)] = str(sha256)
    return hashes


def apply_migrations(
    execute: Callable[[str], object],
    read_applied: Callable[[], Iterable[Sequence[object] | Mapping[str, object]]],
    migrations: Iterable[Migration] = MIGRATIONS,
) -> None:
    """Apply verified migrations through injected SQL callbacks."""
    records = tuple(migrations)
    verify_migration_integrity(records)
    execute(META_SCHEMA)
    applied = _applied_hashes(read_applied())

    for migration in records:
        existing = applied.get(migration.version)
        if existing is not None:
            if existing != migration.sha256:
                raise StoreMigrationError("migration_mismatch")
            continue
        execute(migration.sql)
        execute(
            "INSERT INTO traceguard_schema_migrations (version, sha256) "
            f"VALUES ({migration.version}, '{migration.sha256}')"
        )
