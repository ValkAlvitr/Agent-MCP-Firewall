import unittest

from traceguard.capacity import run_local_capacity


class CapacityTests(unittest.TestCase):
    def test_capacity_harness_reports_deterministic_shape(self):
        report = run_local_capacity(decision=lambda payload: payload["kind"], requests=20, concurrency=4)
        self.assertEqual(report["requests"], 20)
        self.assertEqual(report["concurrency"], 4)
        self.assertEqual(report["errors"], 0)
        self.assertIn("p99", report["latency_ms"])

    def test_capacity_harness_counts_errors(self):
        report = run_local_capacity(decision=lambda payload: (_ for _ in ()).throw(RuntimeError()), requests=5, concurrency=2)
        self.assertEqual(report["errors"], 5)
        self.assertEqual(report["error_rate"], 1.0)
