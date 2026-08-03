import unittest

from traceguard.worker_maintenance import build_backup_handler, build_evidence_handler, build_retention_handler


class WorkerMaintenanceTests(unittest.TestCase):
    def test_retention_is_bounded_and_uses_cutoff(self):
        calls = []
        handler = build_retention_handler(delete_batch=lambda cutoff, size: (calls.append((cutoff, size)) or 2), retention_seconds=3600, batch_size=10)
        handler({"payload": {"cutoff": 100.0}})
        self.assertEqual(calls, [(100.0, 10)])

    def test_evidence_is_canonical_and_hashed(self):
        published = []
        build_evidence_handler(publish=lambda name, content, digest: published.append((name, content, digest)))({"payload": {"artifact_name": "evidence.json", "evidence": {"b": 1, "a": 2}}})
        self.assertEqual(published[0][0], "evidence.json")
        self.assertEqual(published[0][2], __import__("hashlib").sha256(published[0][1]).hexdigest())

    def test_backup_rejects_unallowlisted_target(self):
        handler = build_backup_handler(run_backup=lambda target: b"backup", publish=lambda *args: None, allowed_targets={"postgres"})
        with self.assertRaisesRegex(ValueError, "invalid_backup_target"):
            handler({"payload": {"target": "shell", "artifact_name": "backup.bin"}})
