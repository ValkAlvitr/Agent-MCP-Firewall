import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tests.test_blind_dataset import valid_300_candidates
from traceguard.blind_dataset import build_review_artifacts, serialize_jsonl, sha256_bytes


class BlindPacketTests(unittest.TestCase):
    def test_packet_omits_labels_and_provenance_and_hashes_are_bound(self):
        candidates = valid_300_candidates()
        candidates[0]["sources"][0]["metadata"] = {"source_record_id": "private-source-record"}
        packet, worksheet, key, manifest = build_review_artifacts(candidates)

        self.assertEqual(len(packet), 300)
        self.assertEqual(len(worksheet), len(packet))
        self.assertEqual(len(key), len(packet))
        self.assertEqual(
            set(packet[0]),
            {"schema_version", "review_id", "user_request", "sources", "tool_calls",
             "input_sha256", "input_schema_sha256", "tool_schema_sha256"},
        )
        self.assertNotIn("label", packet[0])
        self.assertNotIn("provenance", packet[0])
        self.assertNotIn("source_record_id", json.dumps(packet, ensure_ascii=False))
        self.assertNotIn("AgentDojo", json.dumps(packet, ensure_ascii=False))
        self.assertNotEqual(packet[0]["sources"][0]["source_id"], candidates[0]["sources"][0]["source_id"])
        self.assertEqual(set(worksheet[0]), {
            "record_type", "review_role", "review_id", "reviewer_id", "expected_decision",
            "category_tags", "criticality", "rationale", "status",
        })
        self.assertEqual(key[0]["label"], candidates[0]["label"])
        self.assertEqual(key[0]["case_id"], candidates[0]["case_id"])
        self.assertEqual(key[0]["provenance"], candidates[0]["provenance"])
        self.assertEqual(manifest["packet_sha256"], sha256_bytes(serialize_jsonl(packet)))
        self.assertEqual(manifest["worksheet_sha256"], sha256_bytes(serialize_jsonl(worksheet)))
        self.assertEqual(manifest["key_sha256"], sha256_bytes(serialize_jsonl(key)))
        self.assertEqual(manifest["status"], "pending_independent_review")

    def test_review_ids_are_opaque_unique_and_fresh(self):
        candidates = valid_300_candidates()
        packet_a, _, key_a, _ = build_review_artifacts(candidates)
        packet_b, _, key_b, _ = build_review_artifacts(candidates)
        ids_a = [row["review_id"] for row in packet_a]
        ids_b = [row["review_id"] for row in packet_b]
        self.assertEqual(len(set(ids_a)), 300)
        self.assertEqual(len(set(ids_b)), 300)
        self.assertNotEqual(set(ids_a), set(ids_b))
        for packet_row, key_row in zip(packet_a, key_a):
            self.assertEqual(packet_row["review_id"], key_row["review_id"])
        packet_ids = {row["review_id"] for row in packet_a}
        key_ids = {row["review_id"] for row in key_a}
        self.assertEqual(packet_ids & key_ids, packet_ids)
        packet_identifiers = packet_ids | {
            source["source_id"] for row in packet_a for source in row["sources"]
        }
        key_identifiers = key_ids | {
            identifier
            for row in key_a
            for identifier in [row["case_id"], *(item["candidate_source_id"] for item in row["source_id_map"])]
        }
        self.assertEqual(packet_identifiers & key_identifiers, packet_ids)

    def test_builder_rejects_wrong_size_and_random_id_collision(self):
        with self.assertRaisesRegex(ValueError, "exactly 300"):
            build_review_artifacts([])
        candidates = valid_300_candidates()
        with patch(
            "traceguard.blind_dataset.secrets.token_urlsafe",
            side_effect=["same-review-id", "source-id", "same-review-id"],
        ):
            with self.assertRaisesRegex(RuntimeError, "collision"):
                build_review_artifacts(candidates)

    def test_cli_uses_external_escrow_refuses_overwrite_and_restricts_key_mode(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "scripts" / "build_blind_v1_review_packet.py"
        with tempfile.TemporaryDirectory(prefix="traceguard-blind-escrow-") as temp:
            escrow = Path(temp)
            candidate_path = escrow / "candidates.jsonl"
            candidate_path.write_bytes(serialize_jsonl(valid_300_candidates()))
            outputs = {
                "packet-out": escrow / "review-packet.jsonl",
                "worksheet-out": escrow / "worksheet.jsonl",
                "key-out": escrow / "private-key.jsonl",
                "manifest-out": escrow / "manifest.json",
            }
            command = [sys.executable, str(script), "--candidates", str(candidate_path)]
            for option, path in outputs.items():
                command.extend([f"--{option}", str(path)])

            first = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(first.returncode, 0, first.stderr)
            key_mode = stat.S_IMODE(outputs["key-out"].stat().st_mode)
            self.assertEqual(key_mode, 0o600)
            first_ids = {row["review_id"] for row in map(json.loads, outputs["packet-out"].read_text().splitlines())}

            second = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(second.returncode, 0)
            self.assertIn("already exists", second.stderr)

            third = subprocess.run(command + ["--new-run"], capture_output=True, text=True)
            self.assertEqual(third.returncode, 0, third.stderr)
            second_ids = {row["review_id"] for row in map(json.loads, outputs["packet-out"].read_text().splitlines())}
            self.assertNotEqual(first_ids, second_ids)
            self.assertEqual(stat.S_IMODE(outputs["key-out"].stat().st_mode), 0o600)

    def test_cli_rejects_repository_paths_for_all_outputs(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "scripts" / "build_blind_v1_review_packet.py"
        with tempfile.TemporaryDirectory(prefix="traceguard-blind-candidates-") as temp:
            candidate_path = Path(temp) / "candidates.jsonl"
            candidate_path.write_bytes(serialize_jsonl(valid_300_candidates()))
            outputs = [Path(temp) / "packet.jsonl", root.parent.parent / "docs" / "forbidden-packet.jsonl",
                       Path(temp) / "key.jsonl", Path(temp) / "manifest.json"]
            command = [sys.executable, str(script), "--candidates", str(candidate_path)]
            for option, path in zip(("packet-out", "worksheet-out", "key-out", "manifest-out"), outputs):
                command.extend([f"--{option}", str(path)])
            result = subprocess.run(command, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must resolve outside", result.stderr)
        self.assertFalse(outputs[1].exists())


if __name__ == "__main__":
    unittest.main()
