import hashlib

import pytest

from traceguard.postgres_schema import (
    MIGRATIONS,
    StoreMigrationError,
    migration_integrity,
    verify_migration_integrity,
)


def test_migrations_are_strictly_ordered_and_cover_durable_domains():
    versions = [migration.version for migration in MIGRATIONS]
    assert versions == sorted(versions)
    assert len(versions) == len(set(versions))

    sql = "\n".join(migration.sql for migration in MIGRATIONS).lower()
    for table in (
        "auth_users",
        "auth_sessions",
        "auth_events",
        "audit_sessions",
        "audit_events",
        "pending_approvals",
        "mcp_servers",
        "setup_operations",
        "memory_source_status",
        "policy_versions",
        "policy_releases",
        "soc_deliveries",
        "qdrant_recovery_ledgers",
    ):
        assert table in sql
    assert "drop table" not in sql


def test_migration_hashes_use_canonical_utf8_sql():
    for migration in MIGRATIONS:
        expected = hashlib.sha256(migration.sql.encode("utf-8")).hexdigest()
        assert migration.sha256 == expected
        assert migration_integrity(migration) == expected


def test_migration_records_are_immutable():
    with pytest.raises(AttributeError):
        MIGRATIONS[0].sql = "ALTER TABLE compromised"


def test_integrity_helper_rejects_tampered_migration_with_safe_error():
    tampered = MIGRATIONS[0].__class__(
        version=MIGRATIONS[0].version,
        name=MIGRATIONS[0].name,
        sql=MIGRATIONS[0].sql + "\n-- tampered",
        sha256=MIGRATIONS[0].sha256,
    )
    with pytest.raises(StoreMigrationError, match="integrity"):
        verify_migration_integrity((tampered,))


def test_integrity_helper_rejects_duplicate_or_out_of_order_versions():
    with pytest.raises(StoreMigrationError, match="version"):
        verify_migration_integrity((MIGRATIONS[1], MIGRATIONS[0]))
