import unittest

from traceguard.recovery_orchestrator import MigrationState, run_upgrade, validate_migration_target


class RecoveryOrchestratorTests(unittest.TestCase):
    def test_downgrade_is_rejected_before_backup(self):
        with self.assertRaisesRegex(ValueError, "downgrade"):
            validate_migration_target(MigrationState(3, 2))

    def test_failed_health_check_rolls_back_services_after_migration(self):
        calls = []
        result = run_upgrade(state=MigrationState(1, 2), backup=lambda: calls.append("backup"), migrate=lambda: calls.append("migrate"), replace_services=lambda: calls.append("replace"), health_check=lambda: False, rollback_services=lambda: calls.append("rollback"))
        self.assertEqual(result, "rolled_back_services_schema_preserved")
        self.assertEqual(calls, ["backup", "migrate", "replace", "rollback"])
