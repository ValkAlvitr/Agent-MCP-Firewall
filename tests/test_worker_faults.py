import tempfile
import unittest
from pathlib import Path

from traceguard.service import DurableWorkerScheduler
from traceguard.store import AuditStore


class WorkerFaultAndRestartTests(unittest.TestCase):
    def test_two_workers_cannot_claim_one_job(self):
        with tempfile.TemporaryDirectory() as directory:
            store = AuditStore(Path(directory) / "worker.db")
            store.enqueue_worker_job(job_type="soc", idempotency_key="race", payload={}, next_attempt_at=1)
            first = store.claim_worker_job(worker_id="a", now=1)
            second = store.claim_worker_job(worker_id="b", now=1)
            self.assertIsNotNone(first)
            self.assertIsNone(second)
            store.close()

    def test_retry_state_survives_close_and_reopen(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "worker.db"
            store = AuditStore(path)
            job = store.enqueue_worker_job(job_type="soc", idempotency_key="restart", payload={}, next_attempt_at=1)
            scheduler = DurableWorkerScheduler(store, "a", {"soc": lambda row: (_ for _ in ()).throw(RuntimeError())})
            scheduler.run_once(now=1)
            store.close()
            reopened = AuditStore(path)
            row = reopened.conn.execute("select status,last_error from worker_jobs where id=?", (job["id"],)).fetchone()
            self.assertEqual(tuple(row), ("pending", "operation_failed"))
            reopened.close()

    def test_unsupported_job_is_terminal_and_stable(self):
        with tempfile.TemporaryDirectory() as directory:
            store = AuditStore(Path(directory) / "worker.db")
            job = store.enqueue_worker_job(job_type="unknown", idempotency_key="dead", payload={}, next_attempt_at=1)
            scheduler = DurableWorkerScheduler(store, "a", {})
            self.assertEqual(scheduler.run_once(now=1)["status"], "dead_letter")
            self.assertIsNone(store.claim_worker_job(worker_id="b", now=2))
            row = store.conn.execute("select status from worker_jobs where id=?", (job["id"],)).fetchone()
            self.assertEqual(row[0], "dead_letter")
            store.close()
