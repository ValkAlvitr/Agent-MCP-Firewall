import unittest

from traceguard.capacity import build_workload, summarize_latencies


class CapacityToolsTests(unittest.TestCase):
    def test_workload_is_deterministic_and_has_fifty_sessions(self) -> None:
        first = build_workload(seed=20260730, sessions=50, requests_per_session=4)
        second = build_workload(seed=20260730, sessions=50, requests_per_session=4)
        self.assertEqual(first, second)
        self.assertEqual({item["session_id"] for item in first}, {f"session-{i:03d}" for i in range(1, 51)})
        self.assertEqual(len(first), 200)
        self.assertTrue(all("password" not in item and "token" not in item for item in first))

    def test_summary_reports_percentiles_and_error_rate(self) -> None:
        summary = summarize_latencies([1, 2, 3, 4, 100], errors=1)
        self.assertEqual(summary["count"], 5)
        self.assertEqual(summary["p95_ms"], 100.0)
        self.assertEqual(summary["p99_ms"], 100.0)
        self.assertEqual(summary["error_rate"], 0.2)


if __name__ == "__main__":
    unittest.main()
