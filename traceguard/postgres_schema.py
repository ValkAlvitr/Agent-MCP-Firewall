"""Immutable PostgreSQL schema migrations for durable TraceGuard state.

This module deliberately contains no connection, environment, or credential
handling. Applying these statements belongs to the PostgreSQL store layer.
"""

from __future__ import annotations

import hashlib
import re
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
    hashes: dict[int, str] = {}
    for record in records:
        try:
            if isinstance(record, Mapping):
                if set(record) != {"version", "sha256"}:
                    raise ValueError
                version = record["version"]
                sha256 = record["sha256"]
            else:
                if len(record) != 2:
                    raise ValueError
                version, sha256 = record
            if type(version) is not int or version <= 0:
                raise ValueError
            if type(sha256) is not str or re.fullmatch(r"[0-9a-f]{64}", sha256) is None:
                raise ValueError
            if version in hashes:
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise StoreMigrationError("migration_state_invalid") from None
        hashes[version] = sha256
    return hashes


def apply_migrations(
    execute: Callable[[str], object],
    read_applied: Callable[[], Iterable[Sequence[object] | Mapping[str, object]]],
    migrations: Iterable[Migration] = MIGRATIONS,
    *,
    begin: Callable[[], object] | None = None,
    commit: Callable[[], object] | None = None,
    rollback: Callable[[], object] | None = None,
) -> None:
    """Apply verified migrations through injected SQL callbacks."""
    transaction_callbacks = (begin, commit, rollback)
    if any(callback is not None for callback in transaction_callbacks) and not all(
        callback is not None for callback in transaction_callbacks
    ):
        raise StoreMigrationError("migration_transaction_invalid")

    records = tuple(migrations)
    verify_migration_integrity(records)
    try:
        execute(META_SCHEMA)
    except Exception as error:
        raise StoreMigrationError("migration_apply_failed") from error
    applied = _applied_hashes(read_applied())

    for migration in records:
        existing = applied.get(migration.version)
        if existing is not None:
            if existing != migration.sha256:
                raise StoreMigrationError("migration_mismatch")
            continue
        started = False
        try:
            if begin is not None:
                begin()
                started = True
            execute(migration.sql)
            execute(
                "INSERT INTO traceguard_schema_migrations (version, sha256) "
                f"VALUES ({migration.version}, '{migration.sha256}')"
            )
            if commit is not None:
                commit()
        except Exception as error:
            if started and rollback is not None:
                try:
                    rollback()
                except Exception:
                    pass
            raise StoreMigrationError("migration_apply_failed") from error
