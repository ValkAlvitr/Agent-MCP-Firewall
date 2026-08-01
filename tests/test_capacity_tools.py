import unittest

from loadtest.run_capacity import build_logical_sessions, classify_measurement, sample_host_metrics


class CapacityToolTests(unittest.TestCase):
    def test_logical_sessions_are_stable_and_evenly_selected(self):
        sessions = build_logical_sessions(seed=20260730, count=50)

        self.assertEqual(len(sessions), 50)
        self.assertEqual(len(set(sessions)), 50)
        self.assertEqual([sessions[index % 50] for index in range(100)], sessions * 2)

    def test_dropped_calls_are_errors(self):
        result = classify_measurement(
            planned=10,
            status_errors=1,
            dropped=2,
            completed_by_deadline=8,
        )

        self.assertEqual(result["errors"], 3)
        self.assertEqual(result["error_rate"], 0.3)

    def test_host_sample_contains_operational_capacity_fields(self):
        sample = sample_host_metrics()

        self.assertIn("cpu_load_1m", sample)
        self.assertIn("memory_available_mb", sample)
        self.assertIn("disk_free_mb", sample)
