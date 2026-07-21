import json
import unittest

from traceguard.replay_usability import run_redacted_replay, usability_summary


class ReplayUsabilityTests(unittest.TestCase):
    def test_replay_records_only_redacted_sequence_metadata(self):
        report = run_redacted_replay(sequences=[{"category": "operations", "step_count": 3, "raw": "secret"}], evaluator=lambda item: {"allowed": True, "approval_required": False})
        self.assertEqual(report["sequence_count"], 1)
        self.assertNotIn("secret", json.dumps(report))
        self.assertNotIn("step_count", json.dumps(report["rows"][0]))

    def test_usability_summary_calculates_rates(self):
        report = usability_summary(installation_minutes=[10, 20], connection_minutes=[5, 7], task_completion=[True, False, True], approval_minutes=[1, 3])
        self.assertEqual(report["installation_median_minutes"], 15)
        self.assertEqual(report["task_completion_rate"], 2 / 3)
