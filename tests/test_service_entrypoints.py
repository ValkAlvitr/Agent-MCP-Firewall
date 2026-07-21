import argparse
import unittest
from unittest.mock import patch

from traceguard import cli
from traceguard.service import DurableWorkerScheduler, WorkerScheduler
from traceguard.store import AuditStore
from traceguard.observability import MetricRegistry
from pathlib import Path
import tempfile


class ServiceEntrypointTests(unittest.TestCase):
    def test_gateway_stdio_dispatches_existing_proxy(self):
        args = argparse.Namespace(mode="stdio", endpoint="", policy="p", user_request="u", mcp_server="m", backend_cmd="", timeout=1, audit_db="")
        with patch.object(cli, "_mcp_stdio") as proxy:
            cli._gateway(args)
        proxy.assert_called_once_with(args)

    def test_gateway_http_requires_endpoint(self):
        args = argparse.Namespace(mode="http", endpoint="", policy="p", user_request="u", mcp_server="m", backend_cmd="", timeout=1, audit_db="")
        with self.assertRaisesRegex(SystemExit, "requires an endpoint"):
            cli._gateway(args)

    def test_worker_forwards_interval(self):
        args = argparse.Namespace(interval=2.5)
        with patch.object(cli, "run_worker") as worker:
            cli._worker(args)
        worker.assert_called_once_with(interval=2.5)

    def test_worker_scheduler_runs_each_idempotent_handler_once_per_tick(self):
        calls = []
        scheduler = WorkerScheduler(handlers=(lambda: calls.append("soc"), lambda: calls.append("qdrant")))
        scheduler.run_once()
        self.assertEqual(calls, ["soc", "qdrant"])

    def test_durable_scheduler_completes_claimed_job(self):
        with tempfile.TemporaryDirectory() as directory:
            store = AuditStore(Path(directory) / "worker.db")
            job = store.enqueue_worker_job(job_type="soc", idempotency_key="one", payload={}, next_attempt_at=1)
            seen = []
            scheduler = DurableWorkerScheduler(store, "worker-a", {"soc": lambda row: seen.append(row["id"])})
            self.assertEqual(scheduler.run_once(now=1)["status"], "completed")
            self.assertEqual(seen, [job["id"]])
            self.assertIsNone(store.claim_worker_job(worker_id="worker-b", now=1))
            store.close()

    def test_durable_scheduler_retries_handler_failure_without_raw_error(self):
        with tempfile.TemporaryDirectory() as directory:
            store = AuditStore(Path(directory) / "worker.db")
            job = store.enqueue_worker_job(job_type="soc", idempotency_key="two", payload={}, next_attempt_at=1)
            scheduler = DurableWorkerScheduler(store, "worker-a", {"soc": lambda row: (_ for _ in ()).throw(RuntimeError("secret"))})
            result = scheduler.run_once(now=1)
            self.assertEqual(result["status"], "retry")
            row = store.conn.execute("select status,last_error from worker_jobs where id=?", (job["id"],)).fetchone()
            self.assertEqual(tuple(row), ("pending", "operation_failed"))
            store.close()

    def test_durable_scheduler_records_bounded_metrics(self):
        with tempfile.TemporaryDirectory() as directory:
            store = AuditStore(Path(directory) / "worker.db")
            store.enqueue_worker_job(job_type="soc", idempotency_key="metrics", payload={}, next_attempt_at=1)
            metrics = MetricRegistry()
            DurableWorkerScheduler(store, "worker-a", {"soc": lambda row: None}, metrics=metrics).run_once(now=1)
            snapshot = metrics.snapshot()
            self.assertIn("worker_jobs_completed", str(snapshot))
            self.assertIn("worker_handler_duration_ms", str(snapshot))
            store.close()
