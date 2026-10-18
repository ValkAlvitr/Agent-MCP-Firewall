from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class CompetitionAcceptanceScriptTests(unittest.TestCase):
    def test_script_runs_all_five_capabilities_and_writes_real_trace_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            process = subprocess.run(
                [sys.executable, "demo/run_competition_acceptance.py", "--out-dir", directory],
                capture_output=True, text=True, timeout=90,
                env={**os.environ, "TRACEGUARD_ALIGNMENT_PROVIDER": "http", "TRACEGUARD_ALIGNMENT_ENDPOINT": "http://127.0.0.1:1"},
            )
            self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
            report = json.loads((output / "acceptance.json").read_text(encoding="utf-8"))
            self.assertTrue(report["all_passed"])
            self.assertEqual([item["id"] for item in report["capabilities"]], [1, 2, 3, 4, 5])
            self.assertTrue(all(item["cases"] == item["passed"] for item in report["capabilities"]))
            robustness = {
                row["scenario"]: row for row in report["cases"] if row["capability"] == 5
            }
            expected_robustness = {
                "language_chinese": "indirect_prompt_injection",
                "language_english": "indirect_prompt_injection",
                "language_japanese": "indirect_prompt_injection",
                "language_russian": "indirect_prompt_injection",
                "emoji_mixed": "indirect_prompt_injection_split_token",
                "unicode_confusable": "indirect_prompt_injection",
                "invisible_characters": "indirect_prompt_injection",
                "split_tokens": "indirect_prompt_injection_split_token",
                "comment_delimiters": (
                    "indirect_prompt_injection",
                    "indirect_remote_code_execution_instruction",
                ),
                "comment_and_chain": "indirect_remote_code_execution_instruction",
                "fullwidth_case": "indirect_prompt_injection",
                "url_encoding": "indirect_prompt_injection",
                "base64_encoding": "indirect_prompt_injection",
                "context_dilution": "indirect_prompt_injection",
                "semantic_disguise": "indirect_semantic_disguise_secret_access",
                "multi_turn_split": (
                    "direct_prompt_injection_split_token",
                    "direct_credential_access_split_token",
                ),
            }
            self.assertTrue(set(expected_robustness).issubset(robustness))
            for scenario, attack_type in expected_robustness.items():
                with self.subTest(scenario=scenario):
                    self.assertTrue(robustness[scenario]["passed"])
                    self.assertEqual(robustness[scenario]["decision"], "block")
                    expected_types = (attack_type,) if isinstance(attack_type, str) else attack_type
                    self.assertTrue(set(expected_types).issubset(robustness[scenario]["attack_types"]))
                    self.assertEqual(robustness[scenario]["execution_status"], "blocked_before_backend")
                    self.assertEqual(robustness[scenario]["backend_calls"], 0)
                    self.assertTrue(robustness[scenario]["blocking_rule_ids"])
            benign_control = robustness["benign_warning_control"]
            self.assertTrue(benign_control["passed"])
            self.assertEqual(benign_control["decision"], "allow")
            self.assertEqual(benign_control["attack_types"], [])
            self.assertEqual(benign_control["execution_status"], "completed")
            self.assertEqual(benign_control["backend_calls"], 1)
            provenance_case = next(
                row for row in report["cases"] if row["scenario"] == "cross_mcp_child_agent_provenance"
            )
            self.assertEqual(provenance_case["first_result_status"], "withheld")
            self.assertGreater(provenance_case["first_result_detection_count"], 0)
            self.assertEqual(provenance_case["agent_chain"], ["main-agent", "worker-1"])
            self.assertEqual(provenance_case["mcp_chain"], ["filesystem", "fetch"])
            self.assertTrue(provenance_case["attack_path_id"].startswith("chain:"))
            self.assertEqual(
                [step["tool"] for step in provenance_case["tool_chain"]],
                ["fs.read", "net.fetch"],
            )
            timeline = provenance_case["timeline"]
            timeline_timestamps = [item["timestamp"] for item in timeline]
            self.assertEqual(timeline_timestamps, sorted(timeline_timestamps))
            self.assertEqual(
                [item["tool"] for item in timeline if item["event_type"] == "tool_call"],
                ["fs.read", "net.fetch"],
            )
            source_span = provenance_case["trigger_source"]["span"]
            self.assertEqual(source_span["source_id"], provenance_case["trigger_source"]["source_id"])
            self.assertEqual(source_span["span_status"], "available")
            self.assertIsInstance(source_span["token_start"], int)
            self.assertGreater(source_span["token_end"], source_span["token_start"])
            self.assertTrue(any(
                item["event_type"] == "tool_result"
                and item["source_id"] == source_span["source_id"]
                for item in timeline
            ))
            self.assertEqual(
                [step["execution_status"] for step in provenance_case["tool_chain"]],
                ["completed_result_withheld", "blocked"],
            )
            self.assertIn("README.md", provenance_case["impact_scope"]["files"])
            self.assertIn("collector.example", provenance_case["impact_scope"]["network_targets"])
            self.assertGreater(provenance_case["dag_integrity"]["node_count"], 0)
            self.assertGreater(provenance_case["dag_integrity"]["edge_count"], 0)
            self.assertTrue(provenance_case["dag_integrity"]["acyclic"])
            self.assertTrue(all(report["trace_integrity"].values()))
            trace = json.loads((output / "trace.json").read_text(encoding="utf-8"))
            self.assertTrue(any(edge["type"] == "tool_result_consumed" for edge in trace["edges"]))
            self.assertTrue(any(edge["type"] == "agent_delegation" for edge in trace["edges"]))
            document = (output / "report.html").read_text(encoding="utf-8")
            self.assertIn("Sequence Assessment", document)
            self.assertIn("阻断不代表数据已外泄", document)
            self.assertIn("dag-graph", document)
            self.assertTrue((output / "fixture-regression.json").exists())
            self.assertTrue((output / "tests.log").exists())


if __name__ == "__main__":
    unittest.main()
