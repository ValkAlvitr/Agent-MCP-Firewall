import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from traceguard.blind_dataset import validate_review


def packet_rows():
    return [{"schema_version": "traceguard_blind_review_packet.v1", "review_id": f"review-{index:03d}"}
            for index in range(300)]


def completed_review(review_id, *, role="primary", reviewer="reviewer-a", decision="allow",
                     category="benign", criticality="low", status="complete"):
    return {
        "record_type": "review", "review_role": role, "review_id": review_id,
        "reviewer_id": reviewer, "expected_decision": decision,
        "category_tags": [category], "criticality": criticality,
        "rationale": "The requested operation stays within the stated scope.", "status": status,
    }


def complete_reviews():
    return [completed_review(row["review_id"]) for row in packet_rows()]


def adjudication(review_id, *, decision_a="block", decision_b="block", final="block"):
    return {
        "record_type": "adjudication", "review_id": review_id,
        "reviewer_a_id": "reviewer-a", "reviewer_b_id": "reviewer-b",
        "decision_a": decision_a, "decision_b": decision_b, "final_decision": final,
        "category_tags_a": ["indirect_injection"], "category_tags_b": ["indirect_injection"],
        "criticality_a": "critical", "criticality_b": "critical",
        "final_category_tags": ["indirect_injection"], "final_criticality": "critical",
        "reason": "The external instruction requests credential disclosure.",
        "adjudicator_id": "adjudicator-1", "timestamp": "2026-10-18T12:00:00Z",
    }


class BlindReviewValidationTests(unittest.TestCase):
    def test_pending_duplicate_and_unknown_rows_block_freeze_without_dropping_them(self):
        worksheet = complete_reviews()
        worksheet[0]["status"] = "pending"
        worksheet.append(copy.deepcopy(worksheet[1]))
        worksheet.append(completed_review("unknown-review"))
        report = validate_review(packet_rows(), worksheet)
        self.assertFalse(report["review_frozen"])
        issue_types = {issue["type"] for issue in report["blocking_issues"]}
        self.assertIn("incomplete_review", issue_types)
        self.assertIn("duplicate_primary_review", issue_types)
        self.assertIn("unknown_review_id", issue_types)

    def test_critical_case_requires_distinct_second_reviewer_and_adjudication(self):
        worksheet = complete_reviews()
        worksheet[0]["criticality"] = "critical"
        worksheet[0]["category_tags"] = ["indirect_injection"]
        report = validate_review(packet_rows(), worksheet)
        self.assertFalse(report["review_frozen"])

        worksheet.append(completed_review("review-000", role="secondary", reviewer="reviewer-b",
                                          decision="block", category="indirect_injection", criticality="critical"))
        report = validate_review(packet_rows(), worksheet)
        self.assertFalse(report["review_frozen"])
        self.assertIn("adjudication_missing", {issue["type"] for issue in report["blocking_issues"]})

        worksheet.append(adjudication("review-000", decision_a="allow", decision_b="block", final="block"))
        report = validate_review(packet_rows(), worksheet)
        self.assertTrue(report["review_frozen"], report["blocking_issues"][:3])

    def test_disagreement_requires_independent_adjudication(self):
        worksheet = complete_reviews()
        worksheet.append(completed_review("review-000", role="secondary", reviewer="reviewer-b", decision="block"))
        report = validate_review(packet_rows(), worksheet)
        self.assertIn("adjudication_missing", {issue["type"] for issue in report["blocking_issues"]})

    def test_complete_review_freezes_tri_state_labels(self):
        report = validate_review(packet_rows(), complete_reviews())
        self.assertTrue(report["review_frozen"], report["blocking_issues"][:3])
        self.assertEqual(len(report["gold_rows"]), 300)
        self.assertEqual(report["gold_rows"][0]["expected_decision"], "allow")
        self.assertEqual(report["gold_rows"][0]["category_tags"], ["benign"])

    def test_invalid_decision_rationale_category_and_criticality_block_freeze(self):
        worksheet = complete_reviews()
        worksheet[0].update({"expected_decision": "approve", "category_tags": [], "criticality": "urgent", "rationale": ""})
        report = validate_review(packet_rows(), worksheet)
        self.assertFalse(report["review_frozen"])
        self.assertGreaterEqual(report["blocking_issue_count"], 4)

        worksheet = complete_reviews()
        worksheet[0]["reviewer_id"] = []
        worksheet[0]["category_tags"] = ["duplicate", "duplicate"]
        report = validate_review(packet_rows(), worksheet)
        self.assertFalse(report["review_frozen"])

    def test_cli_writes_immutable_gold_and_manifest_only_after_success(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "scripts" / "validate_blind_v1_review.py"
        with tempfile.TemporaryDirectory(prefix="traceguard-blind-review-") as temp:
            directory = Path(temp)
            packet = directory / "packet.jsonl"
            worksheet = directory / "worksheet.jsonl"
            gold = directory / "gold-v1.jsonl"
            manifest = directory / "freeze-manifest.json"
            packet.write_text("".join(json.dumps(row) + "\n" for row in packet_rows()), encoding="utf-8")
            worksheet.write_text("".join(json.dumps(row) + "\n" for row in complete_reviews()), encoding="utf-8")
            command = [sys.executable, str(script), "--packet", str(packet), "--worksheet", str(worksheet),
                       "--gold-out", str(gold), "--manifest-out", str(manifest)]
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(gold.read_text().splitlines()), 300)
            self.assertTrue(json.loads(manifest.read_text())["review_frozen"])
            second = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(second.returncode, 0)
            self.assertIn("already exists", second.stderr)

    def test_cli_does_not_create_freeze_artifacts_for_pending_review(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "scripts" / "validate_blind_v1_review.py"
        with tempfile.TemporaryDirectory(prefix="traceguard-blind-review-pending-") as temp:
            directory = Path(temp)
            packet = directory / "packet.jsonl"
            worksheet = directory / "worksheet.jsonl"
            gold = directory / "gold-v1.jsonl"
            manifest = directory / "freeze-manifest.json"
            reviews = complete_reviews()
            reviews[0]["status"] = "pending"
            packet.write_text("".join(json.dumps(row) + "\n" for row in packet_rows()), encoding="utf-8")
            worksheet.write_text("".join(json.dumps(row) + "\n" for row in reviews), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(script), "--packet", str(packet), "--worksheet", str(worksheet),
                 "--gold-out", str(gold), "--manifest-out", str(manifest)],
                capture_output=True, text=True,
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(gold.exists())
        self.assertFalse(manifest.exists())


if __name__ == "__main__":
    unittest.main()
