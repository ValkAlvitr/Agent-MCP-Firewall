import unittest
from unittest.mock import patch

from traceguard.performance_benchmark import run_performance_benchmark


class PerformanceBenchmarkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch("traceguard.runtime.alignment_provider_from_env", side_effect=AssertionError("external provider selected")):
            cls.report = run_performance_benchmark(quick=True, repetitions=2, warmups=0)

    def test_quick_profile_covers_five_capabilities_and_end_to_end(self):
        report = self.report

        self.assertEqual(report["schema_version"], "traceguard_performance_benchmark.v1")
        self.assertEqual(
            {item["capability"] for item in report["measurements"]},
            {"source_detection", "intent_alignment", "policy_dsl", "provenance", "robustness", "end_to_end"},
        )
        self.assertTrue(all(item["correctness_passed"] for item in report["measurements"]))
        self.assertTrue(all(item["latency_ms"]["p50"] >= 0 for item in report["measurements"]))
        self.assertIn("environment", report)

    def test_report_exposes_real_comparisons_and_sample_evidence(self):
        self.assertTrue(self.report["comparisons"])
        for row in self.report["measurements"]:
            self.assertEqual(len(row["workload_sha256"]), 64)
            self.assertEqual(len(row["raw_samples"]), row["samples"])
            self.assertGreaterEqual(row["errors"], 0)
            self.assertTrue(row["validation"])

    def test_policy_workloads_exercise_all_three_decisions(self):
        expected = {row["dimensions"].get("expected_decision")
                    for row in self.report["measurements"]
                    if row["capability"] == "policy_dsl" and row["method"] == "full"}
        self.assertEqual(expected, {"allow", "ask_user", "block"})

    def test_provenance_validates_cross_trace_chain_and_dag(self):
        rows = [row for row in self.report["measurements"]
                if row["capability"] == "provenance" and row["method"] == "full"]
        self.assertTrue(rows)
        self.assertTrue(any(row["validation"].get("cross_trace_path") for row in rows))
        self.assertTrue(all(row["validation"].get("acyclic") for row in rows))

    def test_robustness_preserves_exact_byte_sizes_and_benign_controls(self):
        rows = [row for row in self.report["measurements"]
                if row["capability"] == "robustness" and row["method"] == "full"]
        self.assertTrue(rows)
        self.assertTrue(all(row["dimensions"]["input_bytes"] >= 256 for row in rows))
        self.assertTrue(all(row["validation"].get("benign_false_positives") == 0 for row in rows))

    def test_report_rejects_invalid_repetition_counts(self):
        with self.assertRaises(ValueError):
            run_performance_benchmark(quick=True, repetitions=0)


if __name__ == "__main__":
    unittest.main()
