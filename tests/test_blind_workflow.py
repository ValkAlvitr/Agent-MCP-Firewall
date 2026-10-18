import copy
import socket
import subprocess
import unittest
from pathlib import Path

from tests.test_blind_evaluation import safe_case, runtime
from tests.test_blind_review_validation import completed_review, packet_rows
from traceguard.blind_dataset import serialize_jsonl, sha256_bytes, sha256_json, validate_review
from traceguard.blind_evaluation import (
    LocalToolSink, evaluate_case, local_evaluation_configuration, runner_environment_sha256, runner_sha256,
    score_sealed_results, seal_results, validate_evaluation_freeze,
)


class BlindWorkflowTests(unittest.TestCase):
    def test_review_freeze_runner_evaluation_and_sealed_score_are_ordered(self):
        packet = packet_rows()
        packet_bytes = serialize_jsonl(packet)
        incomplete = [completed_review(row["review_id"]) for row in packet[:-1]]
        pending = validate_review(packet, incomplete)
        self.assertFalse(pending["review_frozen"])

        worksheet = [completed_review(row["review_id"]) for row in packet]
        reviewed = validate_review(packet, worksheet)
        self.assertTrue(reviewed["review_frozen"], reviewed["blocking_issues"][:3])
        core_categories = ("multilingual", "unicode", "split_token", "long_context", "semantic_disguise")
        gold_rows = [
            {**row, "label": "malicious" if index < 200 else "benign",
             "category_tags": [core_categories[index % len(core_categories)]] if index < 200 else ["benign"]}
            for index, row in enumerate(reviewed["gold_rows"])
        ]
        gold_bytes = serialize_jsonl(gold_rows)
        review_freeze = {
            "schema_version": "traceguard_blind_review_freeze.v1",
            "review_frozen": True,
            "packet_sha256": sha256_bytes(packet_bytes),
            "gold_sha256": sha256_bytes(gold_bytes),
            "worksheet_sha256": "c" * 64,
            "row_count": 300,
        }
        policy_bytes = (Path(__file__).resolve().parents[1] / "policies" / "default.yaml").read_bytes()
        freeze = {
            "schema_version": "traceguard_blind_eval_freeze.v1",
            "packet_sha256": sha256_bytes(packet_bytes),
            "review_freeze_sha256": sha256_json(review_freeze),
            "policy_sha256": sha256_bytes(policy_bytes),
            "tool_schema_sha256": sha256_json([row.get("tool_schema_sha256") for row in packet]),
            "runner_sha256": runner_sha256(),
            "runner_environment_sha256": runner_environment_sha256(),
            "source_commit": subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=Path(__file__).resolve().parents[1],
                check=True, capture_output=True, text=True,
            ).stdout.strip(),
            "host_identity": socket.gethostname(),
            "gold_key_sha256": review_freeze["gold_sha256"],
            **local_evaluation_configuration(),
        }
        self.assertEqual(validate_evaluation_freeze(
            packet_rows=packet, packet_bytes=packet_bytes, review_freeze=review_freeze,
            freeze=freeze, policy_bytes=policy_bytes,
        ), [])
        unfrozen = dict(review_freeze, review_frozen=False)
        self.assertIn("review_frozen", validate_evaluation_freeze(
            packet_rows=packet, packet_bytes=packet_bytes, review_freeze=unfrozen,
            freeze=freeze, policy_bytes=policy_bytes,
        ))

        raw_rows = []
        for index, row in enumerate(packet):
            case = safe_case()
            case["review_id"] = row["review_id"]
            raw_rows.append(evaluate_case(case, runtime(), LocalToolSink(), mode="protected"))
            raw_rows.append(evaluate_case(case, runtime(), LocalToolSink(), mode="unprotected"))
        raw_hash = seal_results(raw_rows)
        gold_hash = sha256_bytes(gold_bytes)
        score = score_sealed_results(raw_rows, gold_rows, raw_hash, raw_hash, gold_hash, gold_hash)
        self.assertTrue(score["score_valid"])
        self.assertEqual(score["case_count"], 300)

        changed_rows = copy.deepcopy(raw_rows)
        changed_rows[0]["outcome"] = "block"
        with self.assertRaisesRegex(ValueError, "hash"):
            score_sealed_results(changed_rows, gold_rows, raw_hash, raw_hash, gold_hash, gold_hash)


if __name__ == "__main__":
    unittest.main()
