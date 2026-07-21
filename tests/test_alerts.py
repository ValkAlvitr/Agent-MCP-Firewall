import unittest

from traceguard.alerts import dashboard_snapshot, evaluate_alerts


class AlertTests(unittest.TestCase):
    def test_slo_alerts_fire_only_for_declared_breaches(self):
        alerts = evaluate_alerts(decision_latencies_ms=[10, 20, 30, 40, 50], request_count=1000, error_count=1, worker_backlog=1, postgres_available=True, policy_verified=True, dead_letter_count=0)
        fired = {alert.name for alert in alerts if alert.fired}
        self.assertEqual(fired, {"decision_latency_p95", "worker_backlog"})

    def test_dashboard_snapshot_is_json_safe(self):
        alerts = evaluate_alerts(decision_latencies_ms=[1], request_count=1, error_count=0, worker_backlog=0, postgres_available=True, policy_verified=True, dead_letter_count=0)
        snapshot = dashboard_snapshot(alerts=alerts, metrics={"requests": 1})
        self.assertEqual(snapshot["metrics"]["requests"], 1)
        self.assertFalse(any(row["fired"] for row in snapshot["alerts"]))
