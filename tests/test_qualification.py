import unittest

from traceguard.qualification import build_qualification_report, validate_release_gate


class QualificationTests(unittest.TestCase):
    def test_missing_groups_are_not_run_and_not_release_ready(self):
        report = build_qualification_report(config={"image": "test"}, groups={"security": {"status": "passed"}})
        self.assertFalse(report["release_ready"])
        self.assertEqual(report["groups"]["capacity"]["status"], "not_run")

    def test_invalid_status_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "status"):
            build_qualification_report(config={}, groups={"capacity": {"status": "unknown"}})

    def test_release_gate_rejects_not_run_report(self):
        report = build_qualification_report(config={}, groups={})
        with self.assertRaisesRegex(ValueError, "release_gate"):
            validate_release_gate(report)
