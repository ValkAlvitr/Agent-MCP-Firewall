import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class SubmissionDocumentationTests(unittest.TestCase):
    def test_current_handoff_uses_actual_workspace_path(self):
        handoff = (ROOT / "HANDOFF_2026-07-14.md").read_text()
        self.assertIn("/home/lt/innovation", handoff)
        self.assertNotIn("/home/zhyann/innovation", handoff)

    def test_submission_checklist_matches_fixture_count(self):
        fixture_count = len(list((ROOT / "scenarios/fixtures").glob("*.json")))
        checklist = (ROOT / "docs/submission_checklist.md").read_text()
        self.assertIn(f"- {fixture_count} scenarios", checklist)

    def test_default_ecosystem_targets_are_labeled_as_bundled(self):
        target_data = json.loads((ROOT / "demo/mcp_ecosystem_targets.json").read_text())
        self.assertTrue(all(row["name"].startswith("mock-") for row in target_data["targets"]))
        reviewer_docs = "\n".join(
            (ROOT / path).read_text()
            for path in ("README.md", "HANDOFF_2026-07-14.md", "docs/test_flow.md")
        )
        self.assertIn("Bundled MCP Compatibility Eval", reviewer_docs)
        self.assertIn("live third-party", reviewer_docs)

    def test_legacy_handoff_is_marked_cumulative(self):
        legacy = (ROOT / "docs/handoff_record.md").read_text()
        self.assertIn("累计记录", legacy)

    def test_reviewer_docs_distinguish_payload_and_sdk_native_integrations(self):
        reviewer_docs = "\n".join(
            (ROOT / path).read_text()
            for path in (
                "README.md",
                "HANDOFF_2026-07-14.md",
                "docs/deploy.md",
                "docs/test_flow.md",
                "docs/scoring_matrix.md",
                "docs/submission_archive_manifest.md",
            )
        )
        for text in (
            "payload adapter",
            "SDK-native",
            "TraceGuardBlockedToolCall",
            "python -m traceguard.cli agent-sdk-eval",
            "reports/agent-framework-integration.json",
            "reports/agent-framework-integration.html",
            "langgraph.prebuilt.ToolNode",
            "autogen_core.tools.FunctionTool",
            "blocked_delegate_execution_count",
            "ask_delegate_execution_count",
            "deterministic offline",
        ):
            with self.subTest(text=text):
                self.assertIn(text, reviewer_docs)
        self.assertIn("CrewAI remains payload-only", reviewer_docs)
        self.assertNotIn("CrewAI SDK-native support is complete", reviewer_docs)

    def test_native_sdk_docs_record_dependency_and_execution_contracts(self):
        readme = (ROOT / "README.md").read_text()
        test_flow = (ROOT / "docs/test_flow.md").read_text()
        for dependency in (
            "langchain>=1.3.13,<1.4",
            "langgraph>=1.2.9,<1.3",
            "autogen-core>=0.7.5,<0.8",
            "autogen-agentchat>=0.7.5,<0.8",
        ):
            self.assertIn(dependency, readme)
        for verified_version in (
            "langchain 1.3.13",
            "langgraph 1.2.9",
            "autogen-core 0.7.5",
            "autogen-agentchat 0.7.5",
        ):
            self.assertIn(verified_version, test_flow)
        self.assertIn("sync", readme)
        self.assertIn("async", readme)
        self.assertIn("zero denied delegate executions", test_flow)


if __name__ == "__main__":
    unittest.main()
