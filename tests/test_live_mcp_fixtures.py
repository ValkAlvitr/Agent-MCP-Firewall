import sqlite3
import unittest
from dataclasses import FrozenInstanceError

from traceguard.live_mcp_fixtures import sqlite_fixture
from traceguard.policy_provenance import sha256_json


class SQLiteFixtureTests(unittest.TestCase):
    def test_fixture_has_deterministic_seed_and_baseline(self) -> None:
        expected = [
            {"id": 1, "title": "Login failure", "status": "open"},
            {"id": 2, "title": "Docs typo", "status": "closed"},
        ]

        with sqlite_fixture() as fixture:
            with sqlite3.connect(fixture.path) as connection:
                rows = connection.execute(
                    "SELECT id, title, status FROM issues ORDER BY id"
                ).fetchall()

            self.assertEqual(rows, [(1, "Login failure", "open"), (2, "Docs typo", "closed")])
            self.assertEqual(fixture.baseline, sha256_json(expected))
            self.assertEqual(fixture.snapshot(), fixture.baseline)

    def test_snapshot_changes_after_structured_database_write(self) -> None:
        with sqlite_fixture() as fixture:
            with sqlite3.connect(fixture.path) as connection:
                connection.execute("UPDATE issues SET status = 'closed' WHERE id = 1")

            self.assertNotEqual(fixture.snapshot(), fixture.baseline)

    def test_fixture_is_frozen_and_cleans_up_temporary_database(self) -> None:
        with sqlite_fixture() as fixture:
            path = fixture.path
            self.assertTrue(path.is_file())
            with self.assertRaises(FrozenInstanceError):
                fixture.baseline = "changed"  # type: ignore[misc]

        self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
