import hashlib
import unittest

from traceguard.postgres_schema import (
    META_SCHEMA,
    MIGRATIONS,
    StoreMigrationError,
    apply_migrations,
    migration_integrity,
    verify_migration_integrity,
)


class PostgresSchemaTests(unittest.TestCase):
    def test_outbox_event_migration_adds_idempotency_constraint(self):
        migration = next(item for item in MIGRATIONS if item.version == 6)

        self.assertIn("outbox_event_id", migration.sql)
        self.assertIn("unique", migration.sql.lower())
    def test_migrations_are_strictly_ordered_and_cover_durable_domains(self):
        versions = [migration.version for migration in MIGRATIONS]
        self.assertEqual(versions, sorted(versions))
        self.assertEqual(len(versions), len(set(versions)))

        sql = "\n".join(migration.sql for migration in MIGRATIONS).lower()
        for table in (
            "auth_users", "auth_sessions", "auth_events", "audit_sessions",
            "audit_events", "pending_approvals", "mcp_servers", "setup_operations",
            "memory_source_status", "policy_versions", "policy_releases",
            "soc_deliveries", "qdrant_recovery_ledgers",
        ):
            self.assertIn(table, sql)
        self.assertNotIn("drop table", sql)
        self.assertIn("traceguard_schema_migrations", META_SCHEMA.lower())
        for column in ("version", "sha256", "applied_at"):
            self.assertIn(column, META_SCHEMA.lower())

    def test_migration_hashes_use_canonical_utf8_sql(self):
        for migration in MIGRATIONS:
            expected = hashlib.sha256(migration.sql.encode("utf-8")).hexdigest()
            self.assertEqual(migration.sha256, expected)
            self.assertEqual(migration_integrity(migration), expected)

    def test_migration_records_are_immutable(self):
        with self.assertRaises(AttributeError):
            MIGRATIONS[0].sql = "ALTER TABLE compromised"

    def test_integrity_helper_rejects_tampered_migration_with_safe_error(self):
        tampered = MIGRATIONS[0].__class__(
            version=MIGRATIONS[0].version,
            name=MIGRATIONS[0].name,
            sql=MIGRATIONS[0].sql + "\n-- tampered",
            sha256=MIGRATIONS[0].sha256,
        )
        with self.assertRaisesRegex(StoreMigrationError, "integrity"):
            verify_migration_integrity((tampered,))

    def test_integrity_helper_rejects_duplicate_or_out_of_order_versions(self):
        with self.assertRaisesRegex(StoreMigrationError, "version"):
            verify_migration_integrity((MIGRATIONS[1], MIGRATIONS[0]))

    def test_apply_migrations_executes_and_records_each_new_migration(self):
        executed = []
        applied = []

        def execute(sql):
            executed.append(sql)
            if sql.startswith("INSERT INTO traceguard_schema_migrations"):
                migration = MIGRATIONS[len(applied)]
                applied.append((migration.version, migration.sha256))

        apply_migrations(execute, lambda: applied)

        self.assertEqual(executed[0], META_SCHEMA)
        self.assertEqual(executed[1], MIGRATIONS[0].sql)
        self.assertEqual(executed[3], MIGRATIONS[1].sql)
        self.assertEqual(len(executed), 1 + 2 * len(MIGRATIONS))

    def test_apply_migrations_stops_after_hash_mismatch(self):
        executed = []
        applied = ((MIGRATIONS[0].version, "0" * 64),)

        with self.assertRaisesRegex(StoreMigrationError, "migration_mismatch"):
            apply_migrations(executed.append, lambda: applied)

        self.assertEqual(executed, [META_SCHEMA])

    def test_apply_migrations_rejects_duplicate_applied_versions(self):
        applied = (
            (MIGRATIONS[0].version, MIGRATIONS[0].sha256),
            (MIGRATIONS[0].version, MIGRATIONS[0].sha256),
        )

        with self.assertRaisesRegex(StoreMigrationError, "migration_state_invalid"):
            apply_migrations(lambda sql: None, lambda: applied)

    def test_apply_migrations_rejects_malformed_applied_records(self):
        malformed = (("1", MIGRATIONS[0].sha256),)

        with self.assertRaisesRegex(StoreMigrationError, "migration_state_invalid"):
            apply_migrations(lambda sql: None, lambda: malformed)

    def test_apply_migrations_rolls_back_and_normalizes_apply_failure(self):
        events = []

        def execute(sql):
            events.append(("execute", sql))
            if sql.startswith("INSERT INTO traceguard_schema_migrations"):
                raise RuntimeError("metadata write failed")

        with self.assertRaisesRegex(StoreMigrationError, "migration_apply_failed"):
            apply_migrations(
                execute,
                lambda: (),
                begin=lambda: events.append(("begin", None)),
                commit=lambda: events.append(("commit", None)),
                rollback=lambda: events.append(("rollback", None)),
            )

        self.assertEqual([event[0] for event in events], ["execute", "begin", "execute", "execute", "rollback"])

    def test_apply_migrations_rejects_partial_transaction_callbacks_before_any_ddl(self):
        partial_callbacks = (
            {"begin": lambda: None, "commit": lambda: None},
            {"begin": lambda: None, "rollback": lambda: None},
            {"commit": lambda: None, "rollback": lambda: None},
        )

        for callbacks in partial_callbacks:
            with self.subTest(callbacks=tuple(callbacks)):
                executed = []
                with self.assertRaisesRegex(StoreMigrationError, "migration_transaction_invalid"):
                    apply_migrations(executed.append, lambda: (), **callbacks)
                self.assertEqual(executed, [])


if __name__ == "__main__":
    unittest.main()
