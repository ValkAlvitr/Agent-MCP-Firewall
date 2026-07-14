import io
import json
import os
import tempfile
import unittest
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from importlib.metadata import version
from pathlib import Path

from traceguard import cli
from traceguard.agent_sdk_evidence import _canonicalize_trace, build_agent_sdk_evidence


class AgentSDKEvidenceBuilderTests(unittest.TestCase):
    def test_trace_canonicalization_preserves_evidence_and_rewrites_all_node_references(self) -> None:
        trace = {
            "nodes": [
                {
                    "id": "trace-random:0",
                    "trace_id": "trace-random",
                    "timestamp": 123.45,
                    "type": "decision",
                    "payload": {
                        "policy_sha256": "a" * 64,
                        "related_node": "trace-random:0",
                        "timestamp": "signed-source-time",
                    },
                }
            ],
            "edges": [{"from": "trace-random:0", "to": "trace-random:0", "type": "self"}],
        }

        canonical = _canonicalize_trace(trace)

        self.assertEqual(trace["nodes"][0]["id"], "trace-random:0")
        self.assertIn("timestamp", trace["nodes"][0])
        self.assertEqual(canonical["nodes"][0]["id"], "node-1")
        self.assertEqual(canonical["nodes"][0]["trace_id"], "trace-1")
        self.assertNotIn("timestamp", canonical["nodes"][0])
        self.assertEqual(canonical["nodes"][0]["payload"]["related_node"], "node-1")
        self.assertEqual(canonical["nodes"][0]["payload"]["policy_sha256"], "a" * 64)
        self.assertEqual(canonical["nodes"][0]["payload"]["timestamp"], "signed-source-time")
        self.assertEqual(canonical["edges"][0]["from"], "node-1")
        self.assertEqual(canonical["edges"][0]["to"], "node-1")

    def test_builder_runs_native_sdks_and_writes_json_and_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "agent-framework-integration.json"
            html_path = Path(tmp) / "agent-framework-integration.html"

            report = build_agent_sdk_evidence(
                policy_path="policies/default.yaml",
                out_path=str(out_path),
                html_out_path=str(html_path),
            )

            self.assertEqual(json.loads(out_path.read_text(encoding="utf-8")), report)
            self.assertEqual(report["schema_version"], "agent_framework_integration.v1")
            self.assertEqual(report["framework_count"], 2)
            self.assertEqual(
                report["summary"],
                {
                    "sdk_native_count": 2,
                    "passed_count": 2,
                    "failed_count": 0,
                    "all_passed": True,
                },
            )
            self.assertEqual([row["framework"] for row in report["frameworks"]], ["langchain", "autogen"])

            langchain, autogen = report["frameworks"]
            self.assertEqual(
                langchain["package_versions"],
                {"langchain": version("langchain"), "langgraph": version("langgraph")},
            )
            self.assertEqual(
                autogen["package_versions"],
                {
                    "autogen-core": version("autogen-core"),
                    "autogen-agentchat": version("autogen-agentchat"),
                },
            )
            for row in report["frameworks"]:
                with self.subTest(framework=row["framework"]):
                    self.assertEqual(row["integration_mode"], "sdk_native")
                    self.assertEqual(row["allow_semantics"]["decision"], "allow")
                    self.assertEqual(row["block_semantics"]["decision"], "block")
                    self.assertEqual(row["ask_semantics"]["decision"], "ask_user")
                    self.assertEqual(row["blocked_delegate_execution_count"], 0)
                    self.assertEqual(row["ask_delegate_execution_count"], 0)
                    self.assertGreater(row["delegate_execution_count"], 0)
                    self.assertEqual(len(row["trace_sha256"]), 64)
                    self.assertTrue(row["provenance_complete"])
                    self.assertEqual(row["status"], "passed")
                    self.assertNotIn("payload_adapter", json.dumps(row).lower())
                    self.assertNotIn("mock", json.dumps(row).lower())

            self.assertTrue(langchain["sync_support"])
            self.assertTrue(langchain["async_support"])
            self.assertEqual(langchain["sync_outcome"], "passed")
            self.assertEqual(langchain["async_outcome"], "passed")
            self.assertFalse(autogen["sync_support"])
            self.assertTrue(autogen["async_support"])
            self.assertEqual(autogen["sync_outcome"], "not_supported")
            self.assertEqual(autogen["async_outcome"], "passed")

            html = html_path.read_text(encoding="utf-8")
            self.assertIn("SDK-Native Agent Framework Integration", html)
            for heading in ("Framework", "Integration Mode", "Version", "Decision", "Execution", "Provenance"):
                self.assertIn(f">{heading}<", html)
            self.assertEqual(html.count(">sdk_native<"), 2)
            self.assertNotIn("payload_adapter", html.lower())
            self.assertNotIn("mock", html.lower())

    def test_consecutive_runs_are_byte_identical(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first_json = root / "first.json"
            first_html = root / "first.html"
            second_json = root / "second.json"
            second_html = root / "second.html"

            first = build_agent_sdk_evidence(
                policy_path="policies/default.yaml",
                out_path=str(first_json),
                html_out_path=str(first_html),
            )
            second = build_agent_sdk_evidence(
                policy_path="policies/default.yaml",
                out_path=str(second_json),
                html_out_path=str(second_html),
            )

            self.assertEqual(first_json.read_bytes(), second_json.read_bytes())
            self.assertEqual(first_html.read_bytes(), second_html.read_bytes())
            self.assertEqual(
                [row["trace_sha256"] for row in first["frameworks"]],
                [row["trace_sha256"] for row in second["frameworks"]],
            )

    def test_html_escapes_report_values(self) -> None:
        from traceguard.agent_sdk_evidence import write_agent_sdk_evidence_html

        report = {
            "framework_count": 1,
            "summary": {"passed_count": 0, "failed_count": 1, "all_passed": False},
            "frameworks": [
                {
                    "framework": "<script>alert(1)</script>",
                    "package_versions": {"sdk": "1<&"},
                    "status": "failed",
                    "allow_semantics": {"decision": "<allow>"},
                    "delegate_execution_count": 0,
                    "blocked_delegate_execution_count": 0,
                    "provenance_complete": False,
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.html"
            write_agent_sdk_evidence_html(report, path)
            html = path.read_text(encoding="utf-8")

        self.assertNotIn("<script>alert", html)
        self.assertIn("&lt;script&gt;alert", html)
        self.assertIn("1&lt;&amp;", html)


class AgentSDKEvidenceCLITests(unittest.TestCase):
    def test_cli_writes_paths_to_stderr_and_json_to_stdout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            args = Namespace(
                policy="policies/default.yaml",
                out=str(out_path),
                html_out=str(html_path),
            )
            stdout = io.StringIO()
            stderr = io.StringIO()

            with redirect_stdout(stdout), redirect_stderr(stderr):
                cli._agent_sdk_eval(args)

            report = json.loads(stdout.getvalue())
            self.assertTrue(report["summary"]["all_passed"])
            self.assertIn(str(out_path), stderr.getvalue())
            self.assertIn(str(html_path), stderr.getvalue())

    def test_consecutive_cli_runs_emit_identical_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outputs: list[tuple[bytes, bytes, str]] = []
            for index in range(2):
                out_path = root / f"report-{index}.json"
                html_path = root / f"report-{index}.html"
                args = Namespace(
                    policy="policies/default.yaml",
                    out=str(out_path),
                    html_out=str(html_path),
                )
                stdout = io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                    cli._agent_sdk_eval(args)
                outputs.append((out_path.read_bytes(), html_path.read_bytes(), stdout.getvalue()))

            self.assertEqual(outputs[0], outputs[1])


class AgentSDKEvidenceDemoTests(unittest.TestCase):
    def test_offline_demo_is_executable_and_in_normal_runner(self) -> None:
        script = Path("demo/scripts/44_native_agent_sdk_hooks.sh")
        runner = Path("demo/run_all_demos.sh").read_text(encoding="utf-8")

        self.assertTrue(script.is_file())
        self.assertTrue(os.access(script, os.X_OK))
        self.assertIn("agent-sdk-eval", script.read_text(encoding="utf-8"))
        self.assertIn("reports/agent-framework-integration.json", script.read_text(encoding="utf-8"))
        self.assertIn("44_native_agent_sdk_hooks.sh", runner)
        self.assertNotRegex(runner, r'44_native_agent_sdk_hooks\.sh[" ]+\]\s*\n\s*then\s*\n\s*echo "SKIP')


if __name__ == "__main__":
    unittest.main()
