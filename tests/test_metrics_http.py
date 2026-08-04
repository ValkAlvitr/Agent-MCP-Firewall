import unittest

from traceguard.metrics_http import render_prometheus
from traceguard.observability import MetricRegistry
from traceguard.service import DurableWorkerScheduler
from traceguard.store import AuditStore
from pathlib import Path
import tempfile


class MetricsHttpTests(unittest.TestCase):
    def test_prometheus_render_contains_bounded_metric_types(self):
        metrics = MetricRegistry()
        metrics.inc("requests", labels={"service": "gateway"})
        metrics.observe("decision_ms", 12, labels={"service": "gateway"})
        output = render_prometheus(metrics)
        self.assertIn('requests_total{service="gateway"} 1', output)
        self.assertIn('decision_ms_quantile', output)
        self.assertIn('decision_ms_count{service="gateway"} 1', output)

    def test_prometheus_render_contains_fixed_label_worker_backlog_gauges(self):
        with tempfile.TemporaryDirectory() as directory:
            store = AuditStore(Path(directory) / "worker.db")
            store.enqueue_worker_job(job_type="soc", idempotency_key="pending", payload={}, next_attempt_at=999)
            metrics = MetricRegistry()
            DurableWorkerScheduler(store, "worker-a", {"soc": lambda _job: None}, metrics=metrics).run_once(now=100)
            output = render_prometheus(metrics)
            self.assertIn('worker_queue_depth{service="worker"} 1.0', output)
            self.assertIn('worker_jobs_pending{service="worker"} 1.0', output)
            self.assertIn('worker_oldest_pending_age_seconds{service="worker"} 0.0', output)
            store.close()
