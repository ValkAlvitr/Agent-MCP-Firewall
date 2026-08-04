import unittest

from traceguard.alerts import dashboard_snapshot, evaluate_alerts


class AlertTests(unittest.TestCase):
    def test_slo_alerts_fire_only_for_declared_breaches(self):
        alerts = evaluate_alerts(decision_latencies_ms=[10, 20, 30, 40, 50], request_count=1000, error_count=1, worker_backlog=1, postgres_available=True, policy_verified=True, dead_letter_count=0)
        fired = {alert.name for alert in alerts if alert.fired}
        self.assertEqual(fired, {"decision_latency_p95"})

    def test_dashboard_snapshot_is_json_safe(self):
        alerts = evaluate_alerts(decision_latencies_ms=[1], request_count=1, error_count=0, worker_backlog=0, postgres_available=True, policy_verified=True, dead_letter_count=0)
        snapshot = dashboard_snapshot(alerts=alerts, metrics={"requests": 1})
        self.assertEqual(snapshot["metrics"]["requests"], 1)
        self.assertFalse(any(row["fired"] for row in snapshot["alerts"]))

    def test_worker_backlog_alert_allows_transient_queue_work_at_boundaries(self):
        alerts = evaluate_alerts(
            decision_latencies_ms=[1], request_count=1, error_count=0,
            worker_backlog=100, worker_oldest_pending_age_seconds=60,
            postgres_available=True, policy_verified=True, dead_letter_count=0,
        )

        self.assertFalse(next(alert for alert in alerts if alert.name == "worker_backlog").fired)

    def test_worker_backlog_alert_fires_for_depth_or_age_and_dead_letters(self):
        depth_alerts = evaluate_alerts(
            decision_latencies_ms=[1], request_count=1, error_count=0,
            worker_backlog=101, worker_oldest_pending_age_seconds=0,
            postgres_available=True, policy_verified=True, dead_letter_count=0,
        )
        age_alerts = evaluate_alerts(
            decision_latencies_ms=[1], request_count=1, error_count=0,
            worker_backlog=0, worker_oldest_pending_age_seconds=61,
            postgres_available=True, policy_verified=True, dead_letter_count=1,
        )

        self.assertEqual(next(alert for alert in depth_alerts if alert.name == "worker_backlog").reason, "queue depth exceeds 100")
        self.assertEqual(next(alert for alert in age_alerts if alert.name == "worker_backlog").reason, "oldest pending age exceeds 60s")
        self.assertEqual({alert.name for alert in age_alerts if alert.fired}, {"worker_backlog", "worker_dead_letter"})
