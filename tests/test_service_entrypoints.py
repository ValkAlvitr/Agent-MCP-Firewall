import argparse
import os
import unittest
from unittest.mock import MagicMock, patch

from traceguard import cli
from traceguard.service import DurableWorkerScheduler, WorkerScheduler
from traceguard.store import AuditStore
from traceguard.observability import MetricRegistry
from pathlib import Path
import tempfile


class ServiceEntrypointTests(unittest.TestCase):
    def test_gateway_supervisor_parser_exposes_session_budget(self):
        with patch.object(cli, "_gateway_http_supervisor") as supervisor:
            with patch("sys.argv", [
                "traceguard", "gateway-http-supervisor", "http://backend/mcp",
            ]):
                cli.main()
        self.assertEqual(
            supervisor.call_args.args[0].max_sessions_per_principal,
            32,
        )

    def test_http_supervisor_rejects_state_splitting_workers(self):
        with self.assertRaisesRegex(SystemExit, "exactly one worker"):
            cli._gateway_http_supervisor(argparse.Namespace(workers=2))

    def test_http_listener_uses_request_scoped_audit_connections(self):
        args = argparse.Namespace(host="127.0.0.1", port=8080, endpoint="http://backend/mcp", policy="p", timeout=1, audit_db="audit.db", max_sessions_per_principal=32)
        with patch.object(cli, "run_gateway_http") as run, patch.object(cli, "create_store") as factory, patch.object(cli, "_cli_store_config"):
            cli._gateway_http_listener(args)
            self.assertNotIn("backend_factory", run.call_args.kwargs)
            self.assertEqual(run.call_args.kwargs["max_sessions_per_principal"], 32)
            audit = run.call_args.kwargs["audit_session"]()
            self.assertEqual(audit, (factory.return_value, None, True))

    def test_gateway_stdio_dispatches_existing_proxy(self):
        args = argparse.Namespace(mode="stdio", endpoint="", policy="p", user_request="u", mcp_server="m", backend_cmd="", timeout=1, audit_db="")
        with patch.object(cli, "_mcp_stdio") as proxy:
            cli._gateway(args)
        proxy.assert_called_once_with(args)

    def test_gateway_http_requires_endpoint(self):
        args = argparse.Namespace(mode="http", endpoint="", policy="p", user_request="u", mcp_server="m", backend_cmd="", timeout=1, audit_db="")
        with self.assertRaisesRegex(SystemExit, "requires an endpoint"):
            cli._gateway(args)

    def test_worker_builds_gateway_trace_durable_scheduler(self):
        args = argparse.Namespace(interval=2.5, worker_id="explicit-worker", metrics_host="127.0.0.1", metrics_port=9100)
        with patch.object(cli, "run_worker") as worker:
            cli._worker(args)
        self.assertEqual(worker.call_args.kwargs["interval"], 2.5)
        self.assertEqual(worker.call_args.kwargs["metrics"], worker.call_args.kwargs["scheduler"].metrics)
        self.assertEqual(worker.call_args.kwargs["metrics_host"], "127.0.0.1")
        self.assertEqual(worker.call_args.kwargs["metrics_port"], 9100)
        scheduler = worker.call_args.kwargs["scheduler"]
        self.assertEqual(scheduler.worker_id, "explicit-worker")
        self.assertIn("gateway_trace_expand", scheduler.handlers)
        scheduler.store.close()

    def test_worker_uses_environment_identity_before_hostname(self):
        args = argparse.Namespace(interval=1.0, worker_id="", metrics_host="", metrics_port=0)
        with patch.dict(os.environ, {"TRACEGUARD_WORKER_ID": "replica-a"}), \
             patch.object(cli, "run_worker") as worker:
            cli._worker(args)

        self.assertEqual(worker.call_args.kwargs["scheduler"].worker_id, "replica-a")
        worker.call_args.kwargs["scheduler"].store.close()

    def test_worker_reads_backlog_refresh_interval_from_environment(self):
        args = argparse.Namespace(interval=1.0, worker_id="", metrics_host="", metrics_port=0)
        with patch.dict(os.environ, {"TRACEGUARD_WORKER_BACKLOG_REFRESH_SECONDS": "60"}), \
             patch.object(cli, "run_worker") as worker:
            cli._worker(args)

        self.assertEqual(worker.call_args.kwargs["scheduler"].backlog_refresh_seconds, 60.0)
        worker.call_args.kwargs["scheduler"].store.close()

    def test_worker_uses_hostname_when_no_identity_is_configured(self):
        args = argparse.Namespace(interval=1.0, worker_id="", metrics_host="", metrics_port=0)
        with patch.dict(os.environ, {}, clear=True), \
             patch.object(cli.socket, "gethostname", return_value="worker-hostname"), \
             patch.object(cli, "run_worker") as worker:
            cli._worker(args)

        self.assertEqual(worker.call_args.kwargs["scheduler"].worker_id, "worker-hostname")
        worker.call_args.kwargs["scheduler"].store.close()

    def test_worker_backlog_snapshot_command_emits_only_aggregate_json(self):
        store = MagicMock()
        store.worker_backlog_snapshot.return_value = {
            "pending": 2,
            "running": 1,
            "completed": 3,
            "dead_letter": 0,
            "queue_depth": 3,
            "retrying_count": 1,
            "oldest_pending_age_seconds": 4.5,
        }
        with patch.object(cli, "create_store", return_value=store), \
             patch.object(cli, "parse_store_config"), \
             patch("builtins.print") as output:
            cli._worker_backlog_snapshot(argparse.Namespace())

        payload = output.call_args.args[0]
        self.assertEqual(__import__("json").loads(payload)["queue_depth"], 3)
        self.assertNotIn("dsn", payload)
        self.assertNotIn("password", payload)
        store.close.assert_called_once()

    def test_worker_expands_gateway_trace_with_single_atomic_audit_call(self):
        primary_store = MagicMock()
        audit_store = MagicMock()
        args = argparse.Namespace(interval=2.5)
        with patch.dict(os.environ, {"TRACEGUARD_AUDIT_POSTGRES_DSN": "postgresql://audit", "TRACEGUARD_AUDIT_POSTGRES_PASSWORD_FILE": "/tmp/audit-password"}), \
             patch.object(cli, "parse_store_config"), \
             patch.object(cli, "create_store", side_effect=[primary_store, audit_store]), \
             patch.object(cli, "run_worker") as worker:
            cli._worker(args)

        handler = worker.call_args.kwargs["scheduler"].handlers["gateway_trace_expand"]
        events = [{"id": "event-1", "trace_id": "trace", "event_type": "decision", "timestamp": 1.0, "payload": {}}]
        handler({"payload": {"session_id": "session-1", "events": events}})

        audit_store.write_outbox_trace.assert_called_once_with(
            "session-1", kind="gateway_http", name="gateway-backend", events=events,
        )
        audit_store.create_audit_session_mirror.assert_not_called()
        audit_store.insert_outbox_trace_event.assert_not_called()

    def test_worker_uses_individual_gateway_trace_handler_for_sqlite_audit_store(self):
        primary_store = MagicMock(spec=AuditStore)
        args = argparse.Namespace(interval=2.5)
        with patch.dict(os.environ, {}, clear=True), \
             patch.object(cli, "parse_store_config"), \
             patch.object(cli, "create_store", return_value=primary_store), \
             patch.object(cli, "run_worker") as worker:
            cli._worker(args)

        scheduler = worker.call_args.kwargs["scheduler"]
        self.assertIn("gateway_trace_expand", scheduler.handlers)
        self.assertNotIn("gateway_trace_expand", scheduler.batch_handlers)

    def test_worker_expands_gateway_traces_with_one_batch_audit_call(self):
        primary_store = MagicMock()
        audit_store = MagicMock()
        args = argparse.Namespace(interval=2.5)
        with patch.dict(os.environ, {"TRACEGUARD_AUDIT_POSTGRES_DSN": "postgresql://audit", "TRACEGUARD_AUDIT_POSTGRES_PASSWORD_FILE": "/tmp/audit-password"}), \
             patch.object(cli, "parse_store_config"), \
             patch.object(cli, "create_store", side_effect=[primary_store, audit_store]), \
             patch.object(cli, "run_worker") as worker:
            cli._worker(args)

        handler = worker.call_args.kwargs["scheduler"].batch_handlers["gateway_trace_expand"]
        events = [{"id": "event-1", "trace_id": "trace", "event_type": "decision", "timestamp": 1.0, "payload": {}}]
        handler([
            {"payload": {"session_id": "session-1", "events": events}},
            {"payload": {"session_id": "session-2", "events": events}},
        ])

        audit_store.write_outbox_traces_batch.assert_called_once_with([
            {"session_id": "session-1", "kind": "gateway_http", "name": "gateway-backend", "events": events},
            {"session_id": "session-2", "kind": "gateway_http", "name": "gateway-backend", "events": events},
        ])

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

    def test_durable_scheduler_drains_multiple_jobs_per_tick(self):
        with tempfile.TemporaryDirectory() as directory:
            store = AuditStore(Path(directory) / "worker.db")
            for key in ("one", "two", "three"):
                store.enqueue_worker_job(job_type="soc", idempotency_key=key, payload={}, next_attempt_at=1)
            scheduler = DurableWorkerScheduler(store, "worker-a", {"soc": lambda row: None})
            self.assertEqual(scheduler.run_until_idle(now=1, max_jobs=100), 3)
            self.assertIsNone(store.claim_worker_job(worker_id="worker-b", now=1))
            store.close()

    def test_durable_scheduler_completes_a_claimed_batch_after_handler_succeeds(self):
        store = MagicMock()
        jobs = [
            {"id": "one", "job_type": "gateway_trace_expand", "attempts": 0},
            {"id": "two", "job_type": "gateway_trace_expand", "attempts": 0},
        ]
        store.claim_worker_jobs.side_effect = [jobs, []]
        seen = []
        scheduler = DurableWorkerScheduler(
            store,
            "worker-a",
            {},
            batch_handlers={"gateway_trace_expand": lambda rows: seen.append(rows)},
        )

        self.assertEqual(scheduler.run_until_idle(now=1, max_jobs=10), 2)

        self.assertEqual(seen, [jobs])
        store.complete_worker_jobs.assert_called_once_with(["one", "two"], worker_id="worker-a")

    def test_durable_scheduler_leaves_claimed_batch_running_when_handler_fails(self):
        store = MagicMock()
        jobs = [
            {"id": "one", "job_type": "gateway_trace_expand", "attempts": 0},
            {"id": "two", "job_type": "gateway_trace_expand", "attempts": 0},
        ]
        store.claim_worker_jobs.side_effect = [jobs, []]
        scheduler = DurableWorkerScheduler(
            store,
            "worker-a",
            {},
            batch_handlers={"gateway_trace_expand": lambda _rows: (_ for _ in ()).throw(RuntimeError("audit unavailable"))},
        )

        self.assertEqual(scheduler.run_until_idle(now=1, max_jobs=10), 2)

        store.complete_worker_jobs.assert_not_called()
        store.retry_worker_job.assert_not_called()

    def test_durable_scheduler_dead_letters_unsupported_jobs_claimed_with_batch(self):
        store = MagicMock()
        store.claim_worker_jobs.side_effect = [[
            {"id": "unknown", "job_type": "unsupported", "attempts": 0},
        ], []]
        scheduler = DurableWorkerScheduler(
            store,
            "worker-a",
            {},
            batch_handlers={"gateway_trace_expand": lambda _rows: None},
        )

        self.assertEqual(scheduler.run_until_idle(now=1, max_jobs=10), 1)

        store.dead_letter_worker_job.assert_called_once_with(
            "unknown", worker_id="worker-a", error="unsupported_job_type",
        )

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

    def test_durable_scheduler_refreshes_fixed_label_backlog_gauges_after_idle_tick(self):
        with tempfile.TemporaryDirectory() as directory:
            store = AuditStore(Path(directory) / "worker.db")
            store.enqueue_worker_job(job_type="soc", idempotency_key="pending", payload={}, next_attempt_at=999)
            metrics = MetricRegistry()
            DurableWorkerScheduler(store, "worker-a", {"soc": lambda _job: None}, metrics=metrics).run_once(now=100)
            gauges = metrics.gauges
            labels = (("service", "worker"),)
            self.assertEqual(gauges[("worker_queue_depth", labels)], 1.0)
            self.assertEqual(gauges[("worker_jobs_pending", labels)], 1.0)
            self.assertEqual(gauges[("worker_oldest_pending_age_seconds", labels)], 0.0)
            store.close()

    def test_durable_scheduler_rate_limits_backlog_snapshot_collection(self):
        store = MagicMock()
        store.claim_worker_job.return_value = None
        store.worker_backlog_snapshot.return_value = {
            "queue_depth": 0, "pending": 0, "running": 0, "dead_letter": 0,
            "oldest_pending_age_seconds": 0.0, "retrying_count": 0,
        }
        scheduler = DurableWorkerScheduler(store, "worker-a", {}, metrics=MetricRegistry())

        scheduler.run_once(now=100)
        scheduler.run_once(now=104)
        scheduler.run_once(now=105)

        self.assertEqual(store.worker_backlog_snapshot.call_count, 2)

    def test_durable_scheduler_records_snapshot_failure_without_stopping_tick(self):
        store = MagicMock()
        store.claim_worker_job.return_value = None
        store.worker_backlog_snapshot.side_effect = RuntimeError("database unavailable")
        metrics = MetricRegistry()

        self.assertIsNone(DurableWorkerScheduler(store, "worker-a", {}, metrics=metrics).run_once(now=100))
        self.assertEqual(
            metrics.counters[("worker_backlog_snapshot_failures", (("service", "worker"),))],
            1,
        )
