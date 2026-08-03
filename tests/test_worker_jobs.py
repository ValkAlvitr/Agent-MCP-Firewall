import tempfile
import unittest
from pathlib import Path

from traceguard.store import AuditStore


class WorkerJobStoreTests(unittest.TestCase):
    def test_idempotent_enqueue_claim_lease_and_completion(self):
        with tempfile.TemporaryDirectory() as directory:
            store = AuditStore(Path(directory) / "worker.db")
            first = store.enqueue_worker_job(job_type="soc_delivery", idempotency_key="key", payload={"event": "x"}, next_attempt_at=10)
            duplicate = store.enqueue_worker_job(job_type="soc_delivery", idempotency_key="key", payload={"event": "changed"}, next_attempt_at=10)
            self.assertEqual(first["id"], duplicate["id"])
            self.assertEqual(store.claim_worker_job(worker_id="worker-a", now=10)["attempts"], 1)
            self.assertFalse(store.complete_worker_job(first["id"], worker_id="worker-b"))
            self.assertTrue(store.complete_worker_job(first["id"], worker_id="worker-a"))
            store.close()

    def test_expired_lease_can_be_reclaimed(self):
        with tempfile.TemporaryDirectory() as directory:
            store = AuditStore(Path(directory) / "worker.db")
            job = store.enqueue_worker_job(job_type="qdrant", idempotency_key="q", payload={}, next_attempt_at=1)
            store.claim_worker_job(worker_id="worker-a", now=1, lease_seconds=2)
            self.assertEqual(store.reclaim_expired_worker_jobs(now=4), 1)
            reclaimed = store.claim_worker_job(worker_id="worker-b", now=4)
            self.assertEqual(reclaimed["id"], job["id"])
            self.assertEqual(reclaimed["attempts"], 2)
            store.close()
