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
from traceguard.agent_sdk_evidence import build_agent_sdk_evidence


class AgentSDKEvidenceBuilderTests(unittest.TestCase):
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
            for heading in ("Framework", "Version", "Decision", "Execution", "Provenance"):
                self.assertIn(f">{heading}<", html)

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
