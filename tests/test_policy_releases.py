import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from traceguard.store import AuditStore


class PolicyReleaseStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "audit.db"
        self.policy_path = Path(self.tmp.name) / "policy.json"
        self.policy_path.write_text('{"sensitive_paths": [".env"]}\n', encoding="utf-8")
        self.store = AuditStore(self.db_path)

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_release_stores_canonical_hash_and_review_state(self) -> None:
        config = {"secret_keys": ["token"], "sensitive_paths": [".env"]}
        release = self.store.create_policy_release(
            path=str(self.policy_path), config=config, created_by="developer-1", note="tighten secrets"
        )

        canonical = json.dumps(config, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        self.assertEqual(release["status"], "draft")
        self.assertEqual(release["config_sha256"], hashlib.sha256(canonical.encode()).hexdigest())
        self.assertEqual(release["config"], config)
        self.assertEqual(self.store.list_policy_releases(str(self.policy_path))[0]["id"], release["id"])

    def test_review_approve_publish_and_rollback_are_audited(self) -> None:
        self.store.create_policy_version(
            path=str(self.policy_path), config={"sensitive_paths": [".env"]}, note="baseline", created_by="admin-1"
        )
        release = self.store.create_policy_release(
            path=str(self.policy_path),
            config={"sensitive_paths": [".env", "~/.ssh/*"]},
            created_by="developer-1",
        )
        self.store.submit_policy_release_review(release["id"], actor="developer-1")
        approved = self.store.review_policy_release(
            release["id"], reviewer="reviewer-1", decision="approve", comment="reviewed"
        )
        self.assertEqual(approved["status"], "approved")
        published = self.store.publish_policy_release(release["id"], publisher="admin-1")
        self.assertEqual(published["status"], "published")
        self.assertIn("~/.ssh/*", self.policy_path.read_text(encoding="utf-8"))
        self.assertIsNotNone(self.store.get_current_policy_version(str(self.policy_path)))

        rolled_back = self.store.rollback_policy_release(release["id"], publisher="admin-1")
        self.assertEqual(rolled_back["status"], "rolled_back")
        self.assertEqual(rolled_back["rollback_of"], release["id"])
        self.assertNotIn("~/.ssh/*", self.policy_path.read_text(encoding="utf-8"))

    def test_same_user_cannot_approve_or_publish_and_unapproved_cannot_publish(self) -> None:
        release = self.store.create_policy_release(
            path=str(self.policy_path), config={"secret_keys": ["token"]}, created_by="developer-1"
        )
        self.store.submit_policy_release_review(release["id"], actor="developer-1")
        with self.assertRaises(ValueError):
            self.store.review_policy_release(release["id"], reviewer="developer-1", decision="approve")
        with self.assertRaises(ValueError):
            self.store.publish_policy_release(release["id"], publisher="admin-1")

    def test_publish_commit_failure_restores_previous_file_and_db_state(self) -> None:
        release = self.store.create_policy_release(
            path=str(self.policy_path), config={"secret_keys": ["new-token"]}, created_by="developer-1"
        )
        self.store.submit_policy_release_review(release["id"], actor="developer-1")
        self.store.review_policy_release(release["id"], reviewer="reviewer-1", decision="approve")
        original = self.policy_path.read_bytes()
        real_commit = self.store._commit
        self.store._commit = lambda: (_ for _ in ()).throw(sqlite3.OperationalError("commit failed"))
        try:
            with self.assertRaises(sqlite3.OperationalError):
                self.store.publish_policy_release(release["id"], publisher="admin-1")
        finally:
            self.store._commit = real_commit
        self.assertEqual(self.policy_path.read_bytes(), original)
        self.assertEqual(self.store.get_policy_release(release["id"])["status"], "approved")
        self.assertEqual(self.store.list_policy_versions(str(self.policy_path)), [])


if __name__ == "__main__":
    unittest.main()
