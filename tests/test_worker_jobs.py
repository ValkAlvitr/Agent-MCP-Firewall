import tempfile
import unittest
from pathlib import Path

from traceguard.store import AuditStore


class WorkerJobStoreTests(unittest.TestCase):
    def test_gateway_trace_outbox_defers_session_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            store = AuditStore(Path(directory) / "worker.db")
            job = store.create_gateway_trace_outbox(
                "session-1", kind="gateway_http", name="backend", events=[], summary={"decision": "allow"},
            )

            self.assertEqual(store.conn.execute("select count(*) from sessions where id = ?", ("session-1",)).fetchone()[0], 0)
            self.assertEqual(store.conn.execute("select job_type from worker_jobs where id = ?", (job["id"],)).fetchone()[0], "gateway_trace_expand")
            store.close()

    def test_batch_claim_and_completion_require_matching_owner(self):
        with tempfile.TemporaryDirectory() as directory:
            store = AuditStore(Path(directory) / "worker.db")
            for index in range(3):
                store.enqueue_worker_job(job_type="batch", idempotency_key=f"batch-{index}", payload={}, next_attempt_at=1)

            claimed = store.claim_worker_jobs(worker_id="worker-a", limit=2, now=1)

            self.assertEqual(len(claimed), 2)
            self.assertEqual(len({job["id"] for job in claimed}), 2)
            self.assertTrue(all(job["status"] == "running" for job in claimed))
            ids = [job["id"] for job in claimed]
            self.assertEqual(store.complete_worker_jobs(ids, worker_id="worker-b"), 0)
            self.assertEqual(store.complete_worker_jobs(ids, worker_id="worker-a"), 2)
            self.assertEqual(store.worker_backlog_snapshot(now=1)["pending"], 1)
            store.close()

    def test_worker_backlog_snapshot_aggregates_queue_statuses(self):
        with tempfile.TemporaryDirectory() as directory:
            store = AuditStore(Path(directory) / "worker.db")
            jobs = [
                store.enqueue_worker_job(job_type="snapshot", idempotency_key=f"snapshot-{index}", payload={"index": index})
                for index in range(5)
            ]
            rows = [
                ("pending", 0, 80.0, jobs[0]["id"]),
                ("pending", 1, 90.0, jobs[1]["id"]),
                ("running", 1, 70.0, jobs[2]["id"]),
                ("completed", 1, 60.0, jobs[3]["id"]),
                ("dead_letter", 2, 110.0, jobs[4]["id"]),
            ]
            store.conn.executemany(
                "update worker_jobs set status = ?, attempts = ?, created_at = ? where id = ?",
                rows,
            )
            store.conn.commit()

            self.assertEqual(
                store.worker_backlog_snapshot(now=100.0),
                {
                    "pending": 2,
                    "running": 1,
                    "completed": 1,
                    "dead_letter": 1,
                    "queue_depth": 3,
                    "retrying_count": 2,
                    "oldest_pending_age_seconds": 20.0,
                },
            )
            store.conn.execute(
                "update worker_jobs set status = 'completed' where status = 'pending' and created_at < 100"
            )
            store.conn.execute(
                "update worker_jobs set status = 'pending' where id = ?",
                (jobs[4]["id"],),
            )
            store.conn.commit()
            self.assertEqual(store.worker_backlog_snapshot(now=100.0)["oldest_pending_age_seconds"], 0.0)
            store.close()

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
