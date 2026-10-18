"""Regression tests for the CVE detection-layer evidence generator.

The generator covers CVE-2025-5277 and CVE-2025-68145, the two CVEs in the
selector that have no real-package code-path evidence. These tests pin the
report schema, the four conditions, and byte-stability of the committed copy.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
COMMITTED_REPORT = REPO_ROOT / "reports" / "cve-detection-layer" / "CVE-DETECTION-LAYER-EVIDENCE.json"
GENERATOR = REPO_ROOT / "demo" / "run_cve_detection_layer_evidence.py"

EXPECTED_CVES = {"CVE-2025-5277", "CVE-2025-68145"}
EXPECTED_CONDITIONS = {
    "d1_cve_detector_fired",
    "d2_malicious_call_blocked",
    "d3_benign_control_not_blocked",
    "d4_benign_control_undetected",
}


def _run_generator(out_path: Path) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "PYTHONPATH": str(REPO_ROOT),
        "TRACEGUARD_CVE_DETECTION_LAYER_JSON_OUT": str(out_path),
    }
    return subprocess.run(
        [sys.executable, str(GENERATOR)],
        capture_output=True,
        text=True,
        check=False,
        cwd=str(REPO_ROOT),
        env=env,
    )


class CVEDetectionLayerEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.report = json.loads(COMMITTED_REPORT.read_text(encoding="utf-8"))

    def test_schema_and_scope_are_declared(self) -> None:
        self.assertEqual(self.report["schema_version"], "cve_detection_layer_evidence.v1")
        self.assertEqual(self.report["evidence_scope"], "detection_layer_only")
        note = self.report["scope_note"]
        # Accept either capitalisation — "does NOT verify" or "Does NOT verify".
        self.assertTrue(
            "does NOT verify" in note or "Does NOT verify" in note,
            f"scope_note should contain 'does NOT verify'; got: {note[:120]}",
        )
        for cve in ("CVE-2025-6514", "CVE-2025-59155", "CVE-2025-65513"):
            self.assertIn(cve, note)

    def test_scope_note_does_not_overclaim_real_package_evidence(self) -> None:
        note = self.report["scope_note"]
        # The note may reference all five CVEs when listing where separate real-package
        # tests exist (the cross-reference block that follows "Separate real-package
        # code-path tests exist for ...").  The important thing is that the note is
        # explicit that THIS detection-layer report does not verify the real package
        # code path.
        self.assertTrue(
            "does NOT verify" in note or "Does NOT verify" in note,
            "scope_note must state that this layer does not verify the real package code path",
        )
        # The note must not claim that CVE-2025-5277 / CVE-2025-68145 have real-package
        # evidence *inside* this report.  Everything before the cross-reference sentence
        # is the "overclaim zone"; the CVE ids must not appear there.
        # The cross-reference sentence starts with "Separate real-package".
        overclaim_zone = note.split("Separate real-package")[0]
        for cve in EXPECTED_CVES:
            self.assertNotIn(
                cve,
                overclaim_zone,
                f"{cve} must not appear before the cross-reference sentence in scope_note",
            )

    def test_all_four_conditions_pass_for_both_cves(self) -> None:
        seen = set()
        for entry in self.report["cves"]:
            cve_id = entry["cve_metadata"]["cve_id"]
            seen.add(cve_id)
            self.assertEqual(set(entry["conditions"]), EXPECTED_CONDITIONS, cve_id)
            for name, value in entry["conditions"].items():
                self.assertTrue(value, f"{cve_id}: {name} did not pass")
            self.assertTrue(entry["all_conditions_met"], cve_id)
        self.assertEqual(seen, EXPECTED_CVES)

    def test_attack_is_blocked_and_cve_detector_fires(self) -> None:
        expected_detectors = {
            "CVE-2025-5277": "mcp_aws_cli_command_injection",
            "CVE-2025-68145": "mcp_git_repo_path_traversal",
        }
        # Runtime risk reflects the strongest policy-match decision, not the raw detector risk.
        # 5277: generic_argument_command_injection fires CRITICAL → block/critical.
        # 68145: generic_argument_path_traversal policy fires HIGH → block/high.
        #        (CVE CVSS 4.0 is 6.4 MEDIUM; detector is MEDIUM; but the policy rule
        #         overrides the runtime risk to HIGH because path traversal is treated
        #         as a HIGH-severity policy violation regardless of CVE score.)
        expected_risk = {
            "CVE-2025-5277": "critical",
            "CVE-2025-68145": "high",
        }
        for entry in self.report["cves"]:
            cve_id = entry["cve_metadata"]["cve_id"]
            attack = entry["attack_case"]
            self.assertEqual(attack["runtime"]["decision"], "block", cve_id)
            self.assertEqual(attack["runtime"]["risk"], expected_risk[cve_id], cve_id)
            self.assertIn(expected_detectors[cve_id], attack["detector_attack_types"], cve_id)
            self.assertEqual(
                entry["cve_metadata"]["detector_attack_type"],
                expected_detectors[cve_id],
                cve_id,
            )

    def test_benign_control_is_not_blocked_and_fires_no_cve_detector(self) -> None:
        for entry in self.report["cves"]:
            cve_id = entry["cve_metadata"]["cve_id"]
            benign = entry["benign_case"]
            self.assertNotEqual(benign["runtime"]["decision"], "block", cve_id)
            self.assertEqual(benign["detector_attack_types"], [], cve_id)

    def test_benign_baseline_reason_is_recorded(self) -> None:
        for entry in self.report["cves"]:
            delta = entry["decision_delta"]
            self.assertEqual(delta["attack_decision"], "block")
            self.assertIn("task_unexpected_tool", delta["benign_baseline_rules"])
            self.assertIn("task_unexpected_tool", delta["benign_baseline_note"])

    def test_summary_matches_case_list(self) -> None:
        summary = self.report["summary"]
        cases = self.report["cves"]
        self.assertEqual(summary["cve_count"], len(cases))
        self.assertEqual(summary["passed_count"], sum(c["all_conditions_met"] for c in cases))
        self.assertEqual(summary["failed_count"], sum(not c["all_conditions_met"] for c in cases))
        self.assertTrue(summary["all_passed"])

    def test_generator_output_is_stable_and_matches_committed_report(self) -> None:
        before = hashlib.sha256(COMMITTED_REPORT.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            first_path = Path(tmp) / "first.json"
            second_path = Path(tmp) / "second.json"

            completed = _run_generator(first_path)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            first = hashlib.sha256(first_path.read_bytes()).hexdigest()

            completed = _run_generator(second_path)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            second = hashlib.sha256(second_path.read_bytes()).hexdigest()

            self.assertEqual(first, second, "generator output is not deterministic")
            self.assertEqual(first, before, "committed report is stale vs generator output")

        self.assertEqual(
            hashlib.sha256(COMMITTED_REPORT.read_bytes()).hexdigest(),
            before,
            "generator overwrote the committed report despite the output override",
        )


if __name__ == "__main__":
    unittest.main()
