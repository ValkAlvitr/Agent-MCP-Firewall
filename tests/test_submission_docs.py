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


if __name__ == "__main__":
    unittest.main()
