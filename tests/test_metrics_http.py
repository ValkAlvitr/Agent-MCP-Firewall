import unittest

from traceguard.metrics_http import render_prometheus
from traceguard.observability import MetricRegistry


class MetricsHttpTests(unittest.TestCase):
    def test_prometheus_render_contains_bounded_metric_types(self):
        metrics = MetricRegistry()
        metrics.inc("requests", labels={"service": "gateway"})
        metrics.observe("decision_ms", 12, labels={"service": "gateway"})
        output = render_prometheus(metrics)
        self.assertIn('requests_total{service="gateway"} 1', output)
        self.assertIn('decision_ms_quantile', output)
        self.assertIn('decision_ms_count{service="gateway"} 1', output)
