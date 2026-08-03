import json
import unittest

from traceguard.observability import MetricRegistry, correlation_hash, quantile, slo_pass, structured_log


class ObservabilityTests(unittest.TestCase):
    def test_structured_log_redacts_secrets_and_hashes_correlation(self):
        row = json.loads(structured_log(level="INFO", event="decision", fields={"password": "hidden", "route": "/api", "nested": {"token": "secret"}}, correlation_id="trace-1"))
        self.assertEqual(row["password"], "[REDACTED]")
        self.assertEqual(row["nested"]["token"], "[REDACTED]")
        self.assertEqual(row["correlation_hash"], correlation_hash("trace-1"))
        self.assertNotIn("hidden", json.dumps(row))

    def test_metrics_are_bounded_and_compute_slo_quantiles(self):
        metrics = MetricRegistry(max_series=1)
        for value in (10, 20, 30, 40, 50): metrics.observe("decision_ms", value, labels={"service": "gateway"})
        self.assertEqual(quantile([10, 20, 30, 40, 50], .95), 40)
        self.assertTrue(slo_pass([10, 20, 30], percentile=.95, threshold=30))
        with self.assertRaisesRegex(ValueError, "cardinality"):
            metrics.inc("requests", labels={"service": "worker"})
