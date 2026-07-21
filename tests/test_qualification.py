import unittest

from traceguard.qualification import build_qualification_report


class QualificationTests(unittest.TestCase):
    def test_missing_groups_are_not_run_and_not_release_ready(self):
        report = build_qualification_report(config={"image": "test"}, groups={"security": {"status": "passed"}})
        self.assertFalse(report["release_ready"])
        self.assertEqual(report["groups"]["capacity"]["status"], "not_run")

    def test_invalid_status_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "status"):
            build_qualification_report(config={}, groups={"capacity": {"status": "unknown"}})
