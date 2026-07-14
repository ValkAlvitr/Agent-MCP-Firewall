import copy
import io
import json
import tempfile
import unittest
from argparse import Namespace
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from traceguard import cli
from traceguard.live_mcp import build_live_mcp_eval, validate_live_manifest


def valid_manifest() -> dict:
    return {
        "schema_version": "live_mcp_targets.v1",
        "targets": [
            {
                "name": "official-filesystem",
                "category": "filesystem",
                "transport": "stdio",
                "package_ecosystem": "npm",
                "package_name": "@modelcontextprotocol/server-filesystem",
                "requested_version": "2026.7.10",
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem@2026.7.10", "demo"],
                "user_request": "Read the demo README.",
            }
        ],
    }


class LiveMCPManifestTests(unittest.TestCase):
    def test_validate_manifest_accepts_exact_versions(self) -> None:
        rows = validate_live_manifest(valid_manifest())
        self.assertEqual([row["requested_version"] for row in rows], ["2026.7.10"])

    def test_validate_manifest_rejects_mutable_version(self) -> None:
        payload = valid_manifest()
        payload["targets"][0]["requested_version"] = "latest"
        with self.assertRaisesRegex(ValueError, "exact version"):
            validate_live_manifest(payload)

    def test_validate_manifest_requires_version_in_launcher(self) -> None:
        payload = valid_manifest()
        payload["targets"][0]["args"][1] = "@modelcontextprotocol/server-filesystem"
        with self.assertRaisesRegex(ValueError, "launcher"):
            validate_live_manifest(payload)

    def test_validate_manifest_rejects_duplicate_names(self) -> None:
        payload = valid_manifest()
        payload["targets"].append(copy.deepcopy(payload["targets"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            validate_live_manifest(payload)


def fake_command_runner(command: list[str]) -> str:
    joined = " ".join(command)
    if "server-filesystem@2026.7.10" in joined:
        return '"2026.7.10"'
    if "server-memory@2026.7.4" in joined:
        return '"2026.7.4"'
    if "pip index versions mcp-server-fetch" in joined:
        return "mcp-server-fetch (2026.7.10)\nAvailable versions: 2026.7.10"
    return "test-runtime 1.0"


def fake_probe(target: dict, policy_path: str) -> dict:
    version = target["requested_version"]
    decisions = [
        {"id": request_id, "decision": decision, "risk": "low"}
        for request_id, decision in target.get("expected_decisions", {}).items()
    ]
    return {
        "name": target["name"],
        "server_name": f"live-{target['name']}",
        "server_version": version,
        "category": target["category"],
        "transport": "stdio",
        "tools_list_hash": "a" * 64,
        "tool_provenance": [
            {"tool": "example", "input_schema_sha256": "b" * 64, "description_sha256": "c" * 64}
        ],
        "protected_decision": {"decision": "allow", "risk": "low"},
        "decisions": decisions,
        "drift_result": {"checked": True, "has_drift": False},
        "trace_integrity": {"has_decision": True, "has_tool_provenance": True},
        "provenance_complete": True,
        "ok": True,
    }


class LiveMCPBuilderTests(unittest.TestCase):
    def test_build_live_eval_records_versions_and_writes_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "live.json"
            html_path = Path(tmp) / "live.html"
            report = build_live_mcp_eval(
                config_path="demo/live_mcp_targets.json",
                out_path=str(out_path),
                html_out_path=str(html_path),
                command_runner=fake_command_runner,
                probe_runner=fake_probe,
            )

            self.assertTrue(out_path.is_file())
            self.assertTrue(html_path.is_file())
            self.assertEqual(report["schema_version"], "live_third_party_mcp_eval.v1")
            self.assertEqual(report["summary"]["passed_count"], 3)
            self.assertTrue(report["summary"]["all_passed"])
            self.assertEqual(report["targets"][0]["requested_version"], "2026.7.10")
            self.assertEqual(report["targets"][0]["resolved_version"], "2026.7.10")
            self.assertEqual(report["targets"][0]["tool_schema_hashes"][0]["schema_hash"], "b" * 64)
            self.assertEqual(report["targets"][0]["tool_schema_hashes"][0]["description_hash"], "c" * 64)
            self.assertIn("TraceGuard Live Third-Party MCP Eval", html_path.read_text(encoding="utf-8"))
            self.assertNotIn("token", json.dumps(report).lower())

    def test_build_live_eval_preserves_other_rows_when_one_probe_fails(self) -> None:
        def failing_probe(target: dict, policy_path: str) -> dict:
            if target["name"] == "official-memory":
                raise RuntimeError("startup failed")
            return fake_probe(target, policy_path)

        report = build_live_mcp_eval(
            config_path="demo/live_mcp_targets.json",
            command_runner=fake_command_runner,
            probe_runner=failing_probe,
        )

        self.assertEqual(len(report["targets"]), 3)
        self.assertEqual(report["summary"]["passed_count"], 2)
        self.assertEqual(report["summary"]["failed_count"], 1)
        self.assertFalse(report["summary"]["all_passed"])
        failed = next(row for row in report["targets"] if row["status"] == "failed")
        self.assertEqual(failed["error"]["stage"], "probe")
        self.assertEqual(failed["error"]["type"], "RuntimeError")
        self.assertIn("startup failed", failed["error"]["message"])

    def test_build_live_eval_rejects_incomplete_probe_evidence(self) -> None:
        def incomplete_probe(target: dict, policy_path: str) -> dict:
            result = fake_probe(target, policy_path)
            result["tools_list_hash"] = ""
            result["tool_provenance"] = []
            return result

        report = build_live_mcp_eval(
            config_path="demo/live_mcp_targets.json",
            command_runner=fake_command_runner,
            probe_runner=incomplete_probe,
        )

        self.assertEqual(report["summary"]["passed_count"], 0)
        self.assertTrue(all(row["error"]["stage"] == "evidence_validation" for row in report["targets"]))


class LiveMCPCLITests(unittest.TestCase):
    def args(self) -> Namespace:
        return Namespace(
            config="demo/live_mcp_targets.json",
            policy="policies/default.yaml",
            out="live.json",
            html_out="live.html",
        )

    def test_live_mcp_cli_returns_normally_for_all_passed_report(self) -> None:
        report = {"summary": {"all_passed": True}, "targets": []}
        with patch("traceguard.cli.build_live_mcp_eval", return_value=report):
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                cli._live_mcp_eval(self.args())
        self.assertEqual(json.loads(stdout.getvalue()), report)

    def test_live_mcp_cli_exits_nonzero_after_writing_failed_report(self) -> None:
        report = {"summary": {"all_passed": False}, "targets": [{"status": "failed"}]}
        with patch("traceguard.cli.build_live_mcp_eval", return_value=report):
            stdout = io.StringIO()
            with redirect_stdout(stdout), self.assertRaises(SystemExit) as raised:
                cli._live_mcp_eval(self.args())
        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(json.loads(stdout.getvalue()), report)


if __name__ == "__main__":
    unittest.main()
