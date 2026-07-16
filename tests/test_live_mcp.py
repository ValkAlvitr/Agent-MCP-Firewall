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
from traceguard.live_mcp_credentials import load_env_file, redact_secrets, select_target_env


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


def valid_v2_oci_manifest() -> dict:
    digest = "sha256:" + "a" * 64
    return {
        "schema_version": "live_mcp_targets.v2",
        "targets": [
            {
                "name": "github",
                "category": "developer_tools",
                "package_ecosystem": "oci",
                "package_name": "ghcr.io/github/github-mcp-server",
                "requested_version": "v1.6.0",
                "image_digest": digest,
                "command": "docker",
                "args": ["run", "--rm", f"ghcr.io/github/github-mcp-server@{digest}"],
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


class LiveMCPManifestV2Tests(unittest.TestCase):
    def test_validate_v2_manifest_accepts_fixed_oci_digest(self) -> None:
        rows = validate_live_manifest(valid_v2_oci_manifest())

        self.assertEqual(rows[0]["image_digest"], "sha256:" + "a" * 64)
        self.assertEqual(rows[0]["package_ecosystem"], "oci")
        self.assertIs(rows[0]["required"], True)
        self.assertEqual(rows[0]["required_env"], [])

    def test_validate_v2_manifest_rejects_missing_image_digest(self) -> None:
        payload = valid_v2_oci_manifest()
        del payload["targets"][0]["image_digest"]

        with self.assertRaisesRegex(ValueError, "image_digest"):
            validate_live_manifest(payload)

    def test_validate_v2_manifest_rejects_mutable_oci_version(self) -> None:
        payload = valid_v2_oci_manifest()
        payload["targets"][0]["requested_version"] = "latest"

        with self.assertRaisesRegex(ValueError, "v1.6.0"):
            validate_live_manifest(payload)

    def test_validate_v2_manifest_rejects_malformed_image_digest(self) -> None:
        payload = valid_v2_oci_manifest()
        payload["targets"][0]["image_digest"] = "sha256:not-a-digest"

        with self.assertRaisesRegex(ValueError, "image_digest"):
            validate_live_manifest(payload)

    def test_validate_v2_manifest_rejects_non_docker_oci_launcher(self) -> None:
        payload = valid_v2_oci_manifest()
        payload["targets"][0]["command"] = "echo"

        with self.assertRaisesRegex(ValueError, "docker run"):
            validate_live_manifest(payload)

    def test_validate_v2_manifest_rejects_pinned_ref_used_as_option_value(self) -> None:
        payload = valid_v2_oci_manifest()
        pinned_ref = payload["targets"][0]["args"][-1]
        payload["targets"][0]["args"] = [
            "run",
            "--label",
            pinned_ref,
            "alpine:latest",
        ]

        with self.assertRaisesRegex(ValueError, "image"):
            validate_live_manifest(payload)

    def test_validate_v2_manifest_rejects_invalid_or_duplicate_required_env(self) -> None:
        invalid_lists = [["BAD-NAME"], [""], ["TOKEN", "TOKEN"]]
        for required_env in invalid_lists:
            with self.subTest(required_env=required_env):
                payload = valid_v2_oci_manifest()
                payload["targets"][0]["required_env"] = required_env

                with self.assertRaisesRegex(ValueError, "required_env"):
                    validate_live_manifest(payload)


class LiveMCPCredentialTests(unittest.TestCase):
    def write_env_file(self, directory: str, content: str, mode: int = 0o600) -> Path:
        path = Path(directory) / "credentials.env"
        path.write_text(content, encoding="utf-8")
        path.chmod(mode)
        return path

    def test_load_env_file_rejects_group_readable_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_env_file(tmp, "TOKEN=not-printed\n", mode=0o640)

            with self.assertRaisesRegex(ValueError, "chmod 600"):
                load_env_file(path)

    def test_select_target_env_only_forwards_declared_names(self) -> None:
        selected = select_target_env(
            {"DECLARED_TOKEN": "value-one", "UNDECLARED_TOKEN": "value-two"},
            ["DECLARED_TOKEN"],
        )

        self.assertEqual(selected, {"DECLARED_TOKEN": "value-one"})

    def test_select_target_env_ignores_missing_names(self) -> None:
        self.assertEqual(select_target_env({}, ["MISSING_TOKEN"]), {})

    def test_select_target_env_ignores_empty_values(self) -> None:
        selected = select_target_env(
            {"EMPTY_TOKEN": "", "PRESENT_TOKEN": "value"},
            ["EMPTY_TOKEN", "PRESENT_TOKEN"],
        )

        self.assertEqual(selected, {"PRESENT_TOKEN": "value"})

    def test_load_env_file_parses_literals_and_strips_paired_quotes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_env_file(
                tmp,
                "# ignored\n\nPLAIN=literal value\nSINGLE='single value'\nDOUBLE=\"double value\"\n",
            )

            self.assertEqual(
                load_env_file(path),
                {"PLAIN": "literal value", "SINGLE": "single value", "DOUBLE": "double value"},
            )

    def test_load_env_file_rejects_duplicate_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_env_file(tmp, "TOKEN=first\nTOKEN=second\n")

            with self.assertRaisesRegex(ValueError, "duplicate"):
                load_env_file(path)

    def test_load_env_file_rejects_invalid_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_env_file(tmp, "INVALID-KEY=value\n")

            with self.assertRaisesRegex(ValueError, "key"):
                load_env_file(path)

    def test_load_env_file_rejects_shell_and_interpolation_syntax(self) -> None:
        unsafe_values = ("${OTHER}", "$(command)", "`command`")
        for unsafe_value in unsafe_values:
            with self.subTest(unsafe_value=unsafe_value), tempfile.TemporaryDirectory() as tmp:
                path = self.write_env_file(tmp, f"TOKEN={unsafe_value}\n")

                with self.assertRaisesRegex(ValueError, "unsafe"):
                    load_env_file(path)

    def test_redact_secrets_replaces_longest_values_first(self) -> None:
        self.assertEqual(
            redact_secrets("token-long and token", ["token", "token-long", ""]),
            "[redacted] and [redacted]",
        )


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
