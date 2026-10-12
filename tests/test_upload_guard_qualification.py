import json
import tempfile
import unittest
from pathlib import Path

from traceguard.upload_guard_qualification import (
    build_plan,
    merge_results,
    write_plan,
)


class UploadGuardQualificationTests(unittest.TestCase):
    def test_plan_is_deterministic_and_explicitly_nonproduction(self):
        plan = build_plan(["single-principal"], repeats=2)
        self.assertFalse(plan["production_qualification"])
        self.assertEqual(len(plan["runs"]), 2)
        self.assertEqual(plan["runs"][0]["status"], "planned")
        self.assertEqual(plan["runs"][0]["profile"]["principals"], 1)

    def test_plan_rejects_invalid_repeat_count(self):
        with self.assertRaises(ValueError):
            build_plan(repeats=0)

    def test_merge_results_reports_profile_boundary(self):
        plan = build_plan(["single-principal"], repeats=2)
        result = merge_results(plan, [
            {"profile": "single-principal", "passed": True, "p95_ms": 10, "memory_failcnt": 0},
            {"profile": "single-principal", "passed": False, "p95_ms": 20, "memory_failcnt": 1},
        ])
        self.assertFalse(result["synthetic_envelope_passed"])
        self.assertEqual(result["summary"]["single-principal"]["max_p95_ms"], 20)

    def test_write_plan_creates_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "plan.json"
            write_plan(path, ["balanced-multiprincipal"], 1)
            self.assertEqual(json.loads(path.read_text())["runs"][0]["profile"]["principals"], 8)
