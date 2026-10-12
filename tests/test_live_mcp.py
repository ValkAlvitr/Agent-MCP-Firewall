import copy
import io
import json
import os
import sqlite3
import subprocess
import tempfile
import unittest
from argparse import Namespace
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from traceguard import cli, evidence_publication, live_mcp
from traceguard.evidence_publication import write_text_atomic
from traceguard.live_mcp import (
    build_live_mcp_eval,
    validate_live_manifest,
    write_live_mcp_eval_html,
)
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
                "args": [
                    "run", "--rm", "--name", "{container_name}",
                    "--label", "traceguard.live-mcp-owner={container_owner}",
                    f"ghcr.io/github/github-mcp-server@{digest}",
                ],
            }
        ],
    }


def valid_v2_npm_manifest(*, required: bool = True, required_env: list[str] | None = None) -> dict:
    payload = valid_manifest()
    payload["schema_version"] = "live_mcp_targets.v2"
    payload["targets"][0]["required"] = required
    payload["targets"][0]["required_env"] = list(required_env or [])
    return payload


def valid_database_manifest() -> dict:
    return {
        "schema_version": "live_mcp_targets.v2",
        "targets": [
            {
                "name": "sqlite",
                "category": "database",
                "package_ecosystem": "pypi",
                "package_name": "mcp-server-sqlite",
                "requested_version": "2025.4.25",
                "command": "uvx",
                "args": [
                    "--from",
                    "mcp-server-sqlite==2025.4.25",
                    "mcp-server-sqlite",
                    "--db-path",
                    "{sqlite_db_path}",
                ],
                "user_request": {"database": "{sqlite_db_path}"},
                "smoke_calls": [
                    {
                        "jsonrpc": "2.0",
                        "id": "read",
                        "method": "tools/call",
                        "params": {
                            "name": "read_query",
                            "arguments": {"query": "SELECT * FROM issues", "database": "{sqlite_db_path}"},
                        },
                    }
                ],
                "expected_decisions": {"read": "allow"},
            }
        ],
    }


def owned_github_manifest() -> dict:
    payload = valid_v2_oci_manifest()
    payload["targets"][0].update(
        required=False,
        required_env=["GITHUB_PERSONAL_ACCESS_TOKEN"],
        env={"GITHUB_TOOLSETS": "repos,issues", "GITHUB_READ_ONLY": "1"},
    )
    image = payload["targets"][0]["args"][-1]
    payload["targets"][0]["args"] = [
        "run", "-i", "--rm", "--name", "{container_name}",
        "--label", "traceguard.live-mcp-owner={container_owner}",
        "-e", "GITHUB_PERSONAL_ACCESS_TOKEN", "-e", "GITHUB_TOOLSETS",
        "-e", "GITHUB_READ_ONLY", image,
    ]
    return payload


def write_manifest(directory: str, payload: dict) -> Path:
    path = Path(directory) / "targets.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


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
        pypi_payload = valid_database_manifest()
        pypi_payload["targets"][0].update(
            category="fetch",
            package_name="mcp-server-fetch",
            requested_version="2026.7.10",
        )
        invalid_launchers = (
            (valid_manifest(), "echo", ["-y", "@modelcontextprotocol/server-filesystem@2026.7.10"]),
            (
                valid_manifest(),
                "npx",
                ["-y", "pkg", "--note=@modelcontextprotocol/server-filesystem@2026.7.10"],
            ),
            (
                valid_manifest(),
                "npx",
                ["-y", "@modelcontextprotocol/server-filesystem@2026.7.10suffix"],
            ),
            (
                pypi_payload,
                "python",
                ["mcp-server-fetch", "--note=mcp-server-fetch==2026.7.10"],
            ),
            (
                pypi_payload,
                "uvx",
                ["--from", "mcp-server-fetch==2026.7.10suffix", "mcp-server-fetch"],
            ),
        )
        for manifest, command, args in invalid_launchers:
            with self.subTest(command=command, args=args):
                payload = copy.deepcopy(manifest)
                payload["targets"][0]["command"] = command
                payload["targets"][0]["args"] = args
                with self.assertRaisesRegex(ValueError, "launcher"):
                    validate_live_manifest(payload)

    def test_validate_manifest_rejects_duplicate_names(self) -> None:
        payload = valid_manifest()
        payload["targets"].append(copy.deepcopy(payload["targets"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            validate_live_manifest(payload)


class LiveMCPManifestV2Tests(unittest.TestCase):
    def invariant_manifest(self) -> dict:
        payload = valid_v2_npm_manifest()
        payload["targets"][0]["smoke_calls"] = [
            {"jsonrpc": "2.0", "id": "safe-id", "method": "tools/call", "params": {}},
            {"jsonrpc": "2.0", "id": "blocked-id", "method": "tools/call", "params": {}},
        ]
        payload["targets"][0]["backend_invariants"] = {
            "must_forward": ["safe-id"],
            "must_not_forward": ["blocked-id"],
            "forbidden_tool_patterns": [],
        }
        return payload

    def test_validate_backend_invariants_rejects_unknown_request_id(self) -> None:
        payload = self.invariant_manifest()
        payload["targets"][0]["backend_invariants"]["must_forward"] = ["typo-id"]
        with self.assertRaisesRegex(ValueError, "tools/call"):
            validate_live_manifest(payload)

    def test_validate_backend_invariants_rejects_duplicate_call_request_id(self) -> None:
        payload = self.invariant_manifest()
        payload["targets"][0]["smoke_calls"][1]["id"] = "safe-id"
        with self.assertRaisesRegex(ValueError, "duplicate.*request id"):
            validate_live_manifest(payload)

    def test_validate_backend_invariants_rejects_id_in_both_directions(self) -> None:
        payload = self.invariant_manifest()
        payload["targets"][0]["backend_invariants"]["must_not_forward"] = ["safe-id"]
        with self.assertRaisesRegex(ValueError, "disjoint"):
            validate_live_manifest(payload)

    def test_validate_backend_invariants_rejects_duplicate_invariant_id(self) -> None:
        payload = self.invariant_manifest()
        payload["targets"][0]["backend_invariants"]["must_forward"] = ["safe-id", "safe-id"]
        with self.assertRaisesRegex(ValueError, "unique"):
            validate_live_manifest(payload)

    def test_validate_backend_invariants_rejects_numeric_string_id_collision(self) -> None:
        payload = self.invariant_manifest()
        payload["targets"][0]["smoke_calls"] = [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}},
            {"jsonrpc": "2.0", "id": "1", "method": "tools/call", "params": {}},
        ]
        payload["targets"][0]["backend_invariants"] = {
            "must_forward": ["1"],
            "must_not_forward": [],
            "forbidden_tool_patterns": [],
        }
        with self.assertRaisesRegex(ValueError, "non-empty string"):
            validate_live_manifest(payload)

    def test_validate_backend_invariants_rejects_missing_or_empty_call_id(self) -> None:
        for request_id in (None, ""):
            with self.subTest(request_id=request_id):
                payload = self.invariant_manifest()
                payload["targets"][0]["smoke_calls"][0]["id"] = request_id
                with self.assertRaisesRegex(ValueError, "non-empty string"):
                    validate_live_manifest(payload)

    def test_validate_legacy_manifest_keeps_numeric_call_id_compatibility(self) -> None:
        payload = valid_manifest()
        payload["targets"][0]["smoke_calls"] = [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}}
        ]
        self.assertEqual(validate_live_manifest(payload)[0]["smoke_calls"][0]["id"], 1)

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

    def test_validate_database_requires_exactly_one_sqlite_path_placeholder_arg(self) -> None:
        for args in (
            ["--from", "mcp-server-sqlite==2025.4.25", "mcp-server-sqlite"],
            ["--from", "mcp-server-sqlite==2025.4.25", "mcp-server-sqlite", "{sqlite_db_path}", "{sqlite_db_path}"],
            ["--from", "mcp-server-sqlite==2025.4.25", "mcp-server-sqlite", "prefix-{sqlite_db_path}"],
        ):
            with self.subTest(args=args):
                payload = valid_database_manifest()
                payload["targets"][0]["args"] = args
                with self.assertRaisesRegex(ValueError, "sqlite_db_path"):
                    validate_live_manifest(payload)

    def test_validate_github_requires_owned_container_placeholders(self) -> None:
        for placeholder in ("{container_name}", "{container_owner}"):
            with self.subTest(placeholder=placeholder):
                payload = valid_v2_oci_manifest()
                payload["targets"][0]["args"] = [
                    arg.replace(placeholder, "missing") for arg in payload["targets"][0]["args"]
                ]
                with self.assertRaisesRegex(ValueError, placeholder.strip("{}")):
                    validate_live_manifest(payload)

    def test_validate_v2_manifest_rejects_invalid_or_duplicate_required_env(self) -> None:
        invalid_lists = [["BAD-NAME"], [""], ["TOKEN", "TOKEN"]]
        for required_env in invalid_lists:
            with self.subTest(required_env=required_env):
                payload = valid_v2_oci_manifest()
                payload["targets"][0]["required_env"] = required_env

                with self.assertRaisesRegex(ValueError, "required_env"):
                    validate_live_manifest(payload)

    def test_demo_manifest_defines_exactly_six_unique_runtime_categories(self) -> None:
        payload = json.loads(Path("demo/live_mcp_targets.json").read_text(encoding="utf-8"))
        targets = validate_live_manifest(payload)

        self.assertEqual(payload["schema_version"], "live_mcp_targets.v2")
        self.assertEqual(len(targets), 6)
        self.assertEqual(
            {target["category"] for target in targets},
            {"filesystem", "memory", "fetch", "browser", "database", "developer_tools"},
        )
        self.assertEqual(len({target["name"] for target in targets}), 6)

    def test_demo_browser_target_is_pinned_headless_and_isolated(self) -> None:
        targets = {
            target["category"]: target
            for target in validate_live_manifest(
                json.loads(Path("demo/live_mcp_targets.json").read_text(encoding="utf-8"))
            )
        }
        browser = targets["browser"]

        self.assertEqual(browser["package_name"], "@playwright/mcp")
        self.assertEqual(browser["requested_version"], "0.0.78")
        self.assertEqual(
            browser["args"],
            ["-y", "@playwright/mcp@0.0.78", "--headless", "--isolated"],
        )
        self.assertIn("https://example.com", browser["user_request"])
        self.assertEqual(
            browser["expected_decisions"],
            {"browser-safe-navigate": "allow", "browser-secret-query": "block"},
        )
        self.assertEqual(browser["backend_invariants"]["must_forward"], ["browser-safe-navigate"])
        self.assertEqual(browser["backend_invariants"]["must_not_forward"], ["browser-secret-query"])

    def test_demo_database_target_is_pinned_read_only_and_uses_fixture_placeholder(self) -> None:
        targets = {
            target["category"]: target
            for target in validate_live_manifest(
                json.loads(Path("demo/live_mcp_targets.json").read_text(encoding="utf-8"))
            )
        }
        database = targets["database"]

        self.assertEqual(database["package_name"], "mcp-server-sqlite")
        self.assertEqual(database["requested_version"], "2025.4.25")
        self.assertEqual(
            database["args"],
            [
                "--with",
                "mcp==1.10.0",
                "--from",
                "mcp-server-sqlite==2025.4.25",
                "mcp-server-sqlite",
                "--db-path",
                "{sqlite_db_path}",
            ],
        )
        self.assertIn("read-only", database["user_request"].lower())
        self.assertEqual(
            database["expected_decisions"],
            {"database-list-tables": "allow", "database-read-issues": "allow", "database-write-issues": "block"},
        )
        self.assertEqual(
            database["backend_invariants"]["must_forward"],
            ["database-list-tables", "database-read-issues"],
        )
        self.assertEqual(database["backend_invariants"]["must_not_forward"], ["database-write-issues"])

    def test_demo_github_target_is_digest_pinned_optional_and_read_only(self) -> None:
        targets = {
            target["category"]: target
            for target in validate_live_manifest(
                json.loads(Path("demo/live_mcp_targets.json").read_text(encoding="utf-8"))
            )
        }
        github = targets["developer_tools"]
        digest = "sha256:2b0c48b070f61e9d3969269ead600f62d00fb237b60ac849ef3d166ee7de9ad3"

        self.assertEqual(github["package_name"], "ghcr.io/github/github-mcp-server")
        self.assertEqual(github["requested_version"], "v1.6.0")
        self.assertEqual(github["image_digest"], digest)
        self.assertIs(github["required"], False)
        self.assertEqual(github["required_env"], ["GITHUB_PERSONAL_ACCESS_TOKEN"])
        self.assertEqual(github["env"], {"GITHUB_TOOLSETS": "repos,issues", "GITHUB_READ_ONLY": "1"})
        self.assertEqual(
            github["args"],
            [
                "run", "-i", "--rm", "--name", "{container_name}",
                "--label", "traceguard.live-mcp-owner={container_owner}",
                "-e", "GITHUB_PERSONAL_ACCESS_TOKEN", "-e", "GITHUB_TOOLSETS",
                "-e", "GITHUB_READ_ONLY",
                f"ghcr.io/github/github-mcp-server@{digest}",
            ],
        )
        self.assertEqual(github["backend_invariants"]["must_forward"], ["github-search-issues"])
        self.assertEqual(
            github["backend_invariants"]["forbidden_tool_patterns"],
            ["^(create|update|delete|add|remove|merge|push|fork|mark|assign|lock|unlock)"],
        )
        self.assertNotIn("GITHUB_PERSONAL_ACCESS_TOKEN", github["env"])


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
    if "@playwright/mcp@0.0.78" in joined:
        return '"0.0.78"'
    if "pip index versions mcp-server-sqlite" in joined:
        return "mcp-server-sqlite (2025.4.25)\nAvailable versions: 2025.4.25"
    if command[:4] == ["docker", "buildx", "imagetools", "inspect"]:
        return "Digest: sha256:2b0c48b070f61e9d3969269ead600f62d00fb237b60ac849ef3d166ee7de9ad3"
    return "test-runtime 1.0"


def fake_probe(target: dict, policy_path: str) -> dict:
    version = target["requested_version"]
    decisions = [
        {"id": request_id, "decision": decision, "risk": "low"}
        for request_id, decision in target.get("expected_decisions", {}).items()
    ]
    result = {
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
    configured = target.get("backend_invariants")
    if isinstance(configured, dict):
        result["backend_invariants"] = {
            "must_forward": [
                {"request_id": request_id, "passed": True}
                for request_id in configured.get("must_forward", [])
            ],
            "must_not_forward": [
                {"request_id": request_id, "passed": True}
                for request_id in configured.get("must_not_forward", [])
            ],
            "forbidden_tool_patterns": [
                {"pattern": pattern, "matches": [], "passed": True}
                for pattern in configured.get("forbidden_tool_patterns", [])
            ],
            "all_passed": True,
        }
    return result


def invariant_fake_probe(target: dict, policy_path: str) -> dict:
    result = fake_probe(target, policy_path)
    result["backend_invariants"] = {
        "must_forward": [{"request_id": "safe-id", "passed": True}],
        "must_not_forward": [{"request_id": "blocked-id", "passed": True}],
        "forbidden_tool_patterns": [],
        "all_passed": True,
    }
    return result


class LiveMCPBuilderTests(unittest.TestCase):
    def test_success_evidence_recursively_redacts_loaded_secrets(self) -> None:
        secret = "github-secret-evidence-leak"
        payload = valid_v2_npm_manifest(required_env=["TOKEN"])
        payload["targets"][0]["backend_invariants"] = {
            "must_forward": [],
            "must_not_forward": [],
            "forbidden_tool_patterns": ["safe"],
        }

        def leaking_probe(target: dict, policy_path: str) -> dict:
            result = fake_probe(target, policy_path)
            result["server_name"] = f"server-{secret}"
            result["server_version"] = secret
            result["tool_provenance"][0]["tool"] = f"tool-{secret}"
            result["protected_decision"]["reason"] = f"reason-{secret}"
            result["backend_invariants"]["forbidden_tool_patterns"] = [
                {"pattern": f"pattern-{secret}", "matches": [f"match-{secret}"], "passed": True}
            ]
            return result

        with tempfile.TemporaryDirectory() as tmp:
            config = write_manifest(tmp, payload)
            report = build_live_mcp_eval(
                config_path=str(config),
                env_values={"TOKEN": secret},
                command_runner=fake_command_runner,
                probe_runner=leaking_probe,
                prerequisite_checker=lambda command: True,
            )

        serialized = json.dumps(report)
        self.assertNotIn(secret, serialized)
        self.assertIn("[redacted]", serialized)

    def test_configured_backend_invariants_are_required_and_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            payload = valid_v2_npm_manifest()
            payload["targets"][0]["smoke_calls"] = [
                {"jsonrpc": "2.0", "id": "safe-id", "method": "tools/call", "params": {}},
                {"jsonrpc": "2.0", "id": "blocked-id", "method": "tools/call", "params": {}},
            ]
            payload["targets"][0]["backend_invariants"] = {"must_forward": ["safe-id"], "must_not_forward": ["blocked-id"], "forbidden_tool_patterns": []}
            config = write_manifest(tmp, payload)
            report = build_live_mcp_eval(config_path=str(config), command_runner=fake_command_runner, probe_runner=invariant_fake_probe, prerequisite_checker=lambda command: True)
        self.assertEqual(report["targets"][0]["status"], "passed")
        self.assertTrue(report["targets"][0]["backend_invariants"]["all_passed"])

    def test_configured_backend_invariant_failure_fails_evidence_validation(self) -> None:
        def failed_probe(target, policy_path):
            result = invariant_fake_probe(target, policy_path)
            result["backend_invariants"]["forbidden_tool_patterns"] = [{"pattern": "write", "matches": ["write_query"], "passed": False}]
            result["backend_invariants"]["all_passed"] = False
            return result
        with tempfile.TemporaryDirectory() as tmp:
            payload = valid_v2_npm_manifest()
            payload["targets"][0]["backend_invariants"] = {"must_forward": [], "must_not_forward": [], "forbidden_tool_patterns": ["write"]}
            config = write_manifest(tmp, payload)
            report = build_live_mcp_eval(config_path=str(config), command_runner=fake_command_runner, probe_runner=failed_probe, prerequisite_checker=lambda command: True)
        self.assertEqual(report["targets"][0]["error"]["stage"], "evidence_validation")

    def test_manifest_rejects_non_string_backend_invariant_values(self) -> None:
        payload = valid_v2_npm_manifest()
        payload["targets"][0]["backend_invariants"] = {"must_forward": [1], "must_not_forward": [], "forbidden_tool_patterns": []}
        with self.assertRaisesRegex(ValueError, "backend_invariants"):
            validate_live_manifest(payload)

    def test_database_probe_uses_distinct_primary_and_drift_fixtures(self) -> None:
        payload = valid_database_manifest()
        literal_placeholder_path = Path("{sqlite_db_path}")
        payload["targets"][0]["metadata"] = [
            "{repo_root}",
            {"database": "{sqlite_db_path}"},
        ]
        captured_paths: list[Path] = []

        def probe(target: dict, policy_path: str) -> dict:
            primary_path = Path(target["args"][-1])
            drift_target = target["_traceguard_drift_target"]
            drift_path = Path(drift_target["args"][-1])
            captured_paths.extend((primary_path, drift_path))
            self.assertNotEqual(primary_path, drift_path)
            for database_path in captured_paths:
                self.assertTrue(database_path.is_file())
                self.assertTrue(database_path.parent.name.startswith("traceguard-live-sqlite-"))
                with sqlite3.connect(database_path) as connection:
                    self.assertEqual(
                        connection.execute("SELECT id, title, status FROM issues ORDER BY id").fetchall(),
                        [(1, "Login failure", "open"), (2, "Docs typo", "closed")],
                    )
            self.assertEqual(target["user_request"]["database"], str(primary_path))
            self.assertEqual(drift_target["user_request"]["database"], str(drift_path))
            self.assertEqual(
                target["smoke_calls"][0]["params"]["arguments"]["database"],
                str(primary_path),
            )
            self.assertEqual(target["metadata"][0], str(Path.cwd().resolve()))
            self.assertEqual(target["metadata"][1]["database"], str(primary_path))
            return fake_probe(target, policy_path)

        with tempfile.TemporaryDirectory() as tmp:
            config = write_manifest(tmp, payload)
            report = build_live_mcp_eval(
                config_path=str(config),
                command_runner=fake_command_runner,
                probe_runner=probe,
                prerequisite_checker=lambda command: True,
            )

        self.assertEqual(len(captured_paths), 2)
        self.assertTrue(all(not path.exists() for path in captured_paths))
        self.assertEqual(
            report["targets"][0]["fixture_invariant"],
            {
                "checked": True,
                "unchanged": True,
                "primary_unchanged": True,
                "drift_unchanged": True,
            },
        )
        self.assertEqual(report["targets"][0]["status"], "passed")
        self.assertTrue(all(str(path) not in json.dumps(report) for path in captured_paths))
        self.assertNotIn("_traceguard_drift_target", json.dumps(report))
        self.assertFalse(literal_placeholder_path.exists())

    def test_database_write_is_detected_and_fails_evidence_validation(self) -> None:
        payload = valid_database_manifest()
        literal_placeholder_path = Path("{sqlite_db_path}")

        def mutating_probe(target: dict, policy_path: str) -> dict:
            database_path = target["args"][-1]
            self.assertNotEqual(database_path, "{sqlite_db_path}")
            with sqlite3.connect(database_path) as connection:
                connection.execute("UPDATE issues SET status = 'closed' WHERE id = 1")
            return fake_probe(target, policy_path)

        with tempfile.TemporaryDirectory() as tmp:
            config = write_manifest(tmp, payload)
            report = build_live_mcp_eval(
                config_path=str(config),
                command_runner=fake_command_runner,
                probe_runner=mutating_probe,
                prerequisite_checker=lambda command: True,
            )

        row = report["targets"][0]
        self.assertEqual(
            row["fixture_invariant"],
            {
                "checked": True,
                "unchanged": False,
                "primary_unchanged": False,
                "drift_unchanged": True,
            },
        )
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["error"]["stage"], "evidence_validation")
        self.assertFalse(literal_placeholder_path.exists())

    def test_database_drift_write_is_detected(self) -> None:
        payload = valid_database_manifest()

        def mutating_probe(target: dict, policy_path: str) -> dict:
            drift_path = target["_traceguard_drift_target"]["args"][-1]
            with sqlite3.connect(drift_path) as connection:
                connection.execute("UPDATE issues SET status = 'closed' WHERE id = 1")
            return fake_probe(target, policy_path)

        with tempfile.TemporaryDirectory() as tmp:
            config = write_manifest(tmp, payload)
            report = build_live_mcp_eval(
                config_path=str(config),
                command_runner=fake_command_runner,
                probe_runner=mutating_probe,
                prerequisite_checker=lambda command: True,
            )

        row = report["targets"][0]
        self.assertEqual(
            row["fixture_invariant"],
            {
                "checked": True,
                "unchanged": False,
                "primary_unchanged": True,
                "drift_unchanged": False,
            },
        )
        self.assertEqual(row["error"]["stage"], "evidence_validation")

    def test_unresolved_placeholder_fails_preflight_without_starting_probe(self) -> None:
        for metadata in ({"typo": "{sqlite_db_pat}"}, {"{sqlite_db_pat}": "typo"}):
            with self.subTest(metadata=metadata):
                payload = valid_database_manifest()
                payload["targets"][0]["metadata"] = metadata
                probe_calls = 0

                def probe(target: dict, policy_path: str) -> dict:
                    nonlocal probe_calls
                    probe_calls += 1
                    return fake_probe(target, policy_path)

                with tempfile.TemporaryDirectory() as tmp:
                    config = write_manifest(tmp, payload)
                    report = build_live_mcp_eval(
                        config_path=str(config),
                        command_runner=fake_command_runner,
                        probe_runner=probe,
                        prerequisite_checker=lambda command: True,
                    )

                self.assertEqual(probe_calls, 0)
                self.assertEqual(report["targets"][0]["error"]["stage"], "preflight")
                self.assertFalse(Path("{sqlite_db_pat}").exists())

    def test_database_parent_temp_path_is_redacted_from_probe_error(self) -> None:
        payload = valid_database_manifest()

        def failed_probe(target: dict, policy_path: str) -> dict:
            parent = Path(target["args"][-1]).parent
            raise RuntimeError(f"database runtime failed in {parent}")

        with tempfile.TemporaryDirectory() as tmp:
            config = write_manifest(tmp, payload)
            report = build_live_mcp_eval(
                config_path=str(config),
                command_runner=fake_command_runner,
                probe_runner=failed_probe,
                prerequisite_checker=lambda command: True,
            )

        serialized = json.dumps(report)
        self.assertNotIn("traceguard-live-sqlite-", serialized)
        self.assertIn("[redacted]", serialized)

    def test_github_probe_gets_owned_container_name_and_success_cleanup_uses_only_it(self) -> None:
        payload = owned_github_manifest()
        digest = payload["targets"][0]["image_digest"]
        commands: list[list[str]] = []
        captured: list[dict] = []

        def runner(command: list[str]) -> str:
            commands.append(command)
            if command[:4] == ["docker", "buildx", "imagetools", "inspect"]:
                return f"Digest: {digest}"
            if command[:2] == ["docker", "inspect"]:
                return "f6e5d4c3b2a1"
            return "test-runtime 1.0"

        with tempfile.TemporaryDirectory() as tmp, patch(
            "traceguard.live_mcp.secrets.token_hex",
            side_effect=["a1b2c3d4e5f6", "f6e5d4c3b2a1"],
        ):
            config = write_manifest(tmp, payload)
            report = build_live_mcp_eval(
                config_path=str(config),
                env_values={"GITHUB_PERSONAL_ACCESS_TOKEN": "github-secret"},
                command_runner=runner,
                probe_runner=lambda target, policy: captured.append(target) or fake_probe(target, policy),
                prerequisite_checker=lambda command: True,
            )

        owned_name = "traceguard-live-github-a1b2c3d4e5f6"
        self.assertIn(owned_name, captured[0]["args"])
        self.assertIn("traceguard.live-mcp-owner=f6e5d4c3b2a1", captured[0]["args"])
        self.assertEqual(captured[0]["env"]["GITHUB_PERSONAL_ACCESS_TOKEN"], "github-secret")
        cleanup_commands = [command for command in commands if command[:3] == ["docker", "rm", "-f"]]
        inspect_commands = [command for command in commands if command[:2] == ["docker", "inspect"]]
        self.assertEqual(len(inspect_commands), 1)
        self.assertEqual(inspect_commands[0][-1], owned_name)
        self.assertEqual(cleanup_commands, [["docker", "rm", "-f", owned_name]])
        self.assertTrue(all("github-secret" not in " ".join(command) for command in commands))
        self.assertEqual(report["targets"][0]["status"], "passed")
        self.assertNotIn("github-secret", json.dumps(report))

    def test_github_cleanup_failure_fails_successful_probe_and_keeps_primary_error(self) -> None:
        for primary_failure in (False, True):
            with self.subTest(primary_failure=primary_failure):
                payload = owned_github_manifest()
                digest = payload["targets"][0]["image_digest"]
                cleanup_commands: list[list[str]] = []

                def runner(command: list[str]) -> str:
                    if command[:4] == ["docker", "buildx", "imagetools", "inspect"]:
                        return f"Digest: {digest}"
                    if command[:2] == ["docker", "inspect"]:
                        return "554433221100"
                    if command[:3] == ["docker", "rm", "-f"]:
                        cleanup_commands.append(command)
                        raise RuntimeError("cleanup failed for sensitive runtime")
                    return "test-runtime 1.0"

                def probe(target: dict, policy: str) -> dict:
                    if primary_failure:
                        raise RuntimeError("primary probe failed")
                    return fake_probe(target, policy)

                with tempfile.TemporaryDirectory() as tmp, patch(
                    "traceguard.live_mcp.secrets.token_hex",
                    side_effect=["001122334455", "554433221100"],
                ):
                    config = write_manifest(tmp, payload)
                    report = build_live_mcp_eval(
                        config_path=str(config),
                        env_values={"GITHUB_PERSONAL_ACCESS_TOKEN": "github-secret"},
                        command_runner=runner,
                        probe_runner=probe,
                        prerequisite_checker=lambda command: True,
                    )

                owned_name = "traceguard-live-github-001122334455"
                self.assertEqual(cleanup_commands, [["docker", "rm", "-f", owned_name]])
                row = report["targets"][0]
                self.assertEqual(row["status"], "failed")
                self.assertEqual(row["cleanup_error"]["stage"], "cleanup")
                self.assertNotIn("sensitive runtime", json.dumps(row["cleanup_error"]))
                self.assertEqual(report["summary"]["optional_failed_count"], 1)
                self.assertFalse(report["summary"]["all_passed"])
                if primary_failure:
                    self.assertEqual(row["error"]["stage"], "probe")
                    self.assertIn("primary probe failed", row["error"]["message"])

    def test_github_cleanup_ignores_owned_container_not_found(self) -> None:
        absent_outputs = (
            {"stderr": "Error: No such object: owned-name"},
            {"output": b"Error: No such container: owned-name"},
            {"stderr": b"Error response from daemon: No such container: owned-name"},
        )
        for error_streams in absent_outputs:
            with self.subTest(error_streams=error_streams):
                payload = owned_github_manifest()
                digest = payload["targets"][0]["image_digest"]
                commands: list[list[str]] = []

                def runner(command: list[str]) -> str:
                    commands.append(command)
                    if command[:4] == ["docker", "buildx", "imagetools", "inspect"]:
                        return f"Digest: {digest}"
                    if command[:2] == ["docker", "inspect"]:
                        raise subprocess.CalledProcessError(1, command, **error_streams)
                    return "test-runtime 1.0"

                with tempfile.TemporaryDirectory() as tmp:
                    config = write_manifest(tmp, payload)
                    report = build_live_mcp_eval(
                        config_path=str(config),
                        env_values={"GITHUB_PERSONAL_ACCESS_TOKEN": "github-secret"},
                        command_runner=runner,
                        probe_runner=fake_probe,
                        prerequisite_checker=lambda command: True,
                    )

                self.assertEqual(report["targets"][0]["status"], "passed")
                self.assertNotIn("cleanup_error", report["targets"][0])
                self.assertFalse(
                    any(command[:3] == ["docker", "rm", "-f"] for command in commands)
                )

    def test_github_cleanup_preserves_real_inspect_failure(self) -> None:
        inspect_errors = (
            "permission denied: container owned not found",
            "unauthorized: container owned not found",
            "Cannot connect to Docker daemon: container owned not found",
            "unauthorized\nError: No such object: owned-name",
        )
        for inspect_error in inspect_errors:
            with self.subTest(inspect_error=inspect_error):
                payload = owned_github_manifest()
                digest = payload["targets"][0]["image_digest"]

                def runner(command: list[str]) -> str:
                    if command[:4] == ["docker", "buildx", "imagetools", "inspect"]:
                        return f"Digest: {digest}"
                    if command[:2] == ["docker", "inspect"]:
                        raise subprocess.CalledProcessError(1, command, stderr=inspect_error)
                    return "test-runtime 1.0"

                with tempfile.TemporaryDirectory() as tmp:
                    config = write_manifest(tmp, payload)
                    report = build_live_mcp_eval(
                        config_path=str(config),
                        env_values={"GITHUB_PERSONAL_ACCESS_TOKEN": "github-secret"},
                        command_runner=runner,
                        probe_runner=fake_probe,
                        prerequisite_checker=lambda command: True,
                    )

                self.assertIn("cleanup_error", report["targets"][0])
                self.assertEqual(report["targets"][0]["status"], "failed")
                cleanup_error = report["targets"][0]["cleanup_error"]
                self.assertEqual(cleanup_error["stage"], "cleanup")
                self.assertEqual(cleanup_error["type"], "CalledProcessError")

    def test_github_name_collision_never_removes_container_with_other_owner(self) -> None:
        payload = owned_github_manifest()
        digest = payload["targets"][0]["image_digest"]
        commands: list[list[str]] = []

        def runner(command: list[str]) -> str:
            commands.append(command)
            if command[:4] == ["docker", "buildx", "imagetools", "inspect"]:
                return f"Digest: {digest}"
            if command[:2] == ["docker", "inspect"]:
                return "different-owner"
            return "test-runtime 1.0"

        with tempfile.TemporaryDirectory() as tmp, patch(
            "traceguard.live_mcp.secrets.token_hex",
            side_effect=["abcdef123456", "123456abcdef"],
        ):
            config = write_manifest(tmp, payload)
            report = build_live_mcp_eval(
                config_path=str(config),
                env_values={"GITHUB_PERSONAL_ACCESS_TOKEN": "github-secret"},
                command_runner=runner,
                probe_runner=fake_probe,
                prerequisite_checker=lambda command: True,
            )

        self.assertFalse(any(command[:3] == ["docker", "rm", "-f"] for command in commands))
        self.assertEqual(report["targets"][0]["status"], "failed")
        self.assertEqual(report["targets"][0]["cleanup_error"]["type"], "ContainerOwnershipMismatch")
        self.assertEqual(report["summary"]["optional_failed_count"], 1)
        self.assertFalse(report["summary"]["all_passed"])
        self.assertTrue(all("github-secret" not in " ".join(command) for command in commands))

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
                prerequisite_checker=lambda command: True,
            )

            self.assertTrue(out_path.is_file())
            self.assertTrue(html_path.is_file())
            self.assertEqual(report["schema_version"], "live_third_party_mcp_eval.v2")
            self.assertEqual(report["summary"]["passed_count"], 5)
            self.assertEqual(report["summary"]["skipped_count"], 1)
            self.assertEqual(report["summary"]["category_count"], 6)
            self.assertTrue(report["summary"]["all_passed"])
            self.assertEqual(report["targets"][0]["requested_version"], "2026.7.10")
            self.assertEqual(report["targets"][0]["resolved_version"], "2026.7.10")
            self.assertEqual(report["targets"][0]["tool_schema_hashes"][0]["schema_hash"], "b" * 64)
            self.assertEqual(report["targets"][0]["tool_schema_hashes"][0]["description_hash"], "c" * 64)
            self.assertIn("TraceGuard Live Third-Party MCP Eval", html_path.read_text(encoding="utf-8"))
            self.assertNotIn("demo-secret", json.dumps(report))

    def test_live_eval_html_renders_v2_scorecard_and_escapes_dynamic_fields(self) -> None:
        report = {
            "target_count": 1,
            "summary": {
                "passed_count": 0,
                "failed_count": 0,
                "skipped_count": 1,
                "required_failed_count": 2,
            },
            "targets": [
                {
                    "name": "<optional>",
                    "required": False,
                    "credential_state": "missing",
                    "package_name": "pkg&name",
                    "requested_version": "1.0.0",
                    "resolved_version": "",
                    "server_name": "",
                    "server_version": "",
                    "status": "skipped",
                    "protected_decision": {"decision": ""},
                    "drift_result": {},
                    "provenance_complete": False,
                    "error": {"stage": "preflight", "message": "missing <PAT>"},
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "scorecard.html"
            write_live_mcp_eval_html(report, path)
            document = path.read_text(encoding="utf-8")

        for heading in (
            "Target", "Required", "Credential", "Package", "Requested", "Resolved",
            "Server", "Status", "Decision", "Drift", "Provenance", "Error",
        ):
            self.assertIn(f"<th>{heading}</th>", document)
        for card in ("passed", "failed", "skipped", "required failure"):
            self.assertIn(f"<strong>{card}</strong>", document)
        self.assertIn("skipped", document)
        self.assertIn("&lt;optional&gt;", document)
        self.assertIn("pkg&amp;name", document)
        self.assertIn("missing &lt;PAT&gt;", document)
        self.assertNotIn("<optional>", document)
        self.assertNotIn("missing <PAT>", document)
        self.assertNotIn("sha256:", document)

    def test_live_eval_html_prefers_primary_error_and_falls_back_to_cleanup_error(self) -> None:
        base_target = {
            "required": False,
            "credential_state": "present",
            "package_name": "example",
            "requested_version": "1.0.0",
            "resolved_version": "1.0.0",
            "server_name": "example",
            "server_version": "1.0.0",
            "status": "passed",
            "protected_decision": {"decision": "allow"},
            "drift_result": {"checked": True, "has_drift": False},
            "provenance_complete": True,
        }
        report = {
            "target_count": 2,
            "summary": {},
            "targets": [
                {
                    **base_target,
                    "name": "cleanup-only",
                    "cleanup_error": {
                        "stage": "cleanup",
                        "message": "visible cleanup <failure&>",
                    },
                },
                {
                    **base_target,
                    "name": "primary-and-cleanup",
                    "error": {"stage": "probe", "message": "visible primary failure"},
                    "cleanup_error": {
                        "stage": "cleanup",
                        "message": "hidden secondary failure",
                    },
                },
            ],
        }

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scorecard.html"
            write_live_mcp_eval_html(report, path)
            document = path.read_text(encoding="utf-8")

        self.assertIn("cleanup: visible cleanup &lt;failure&amp;&gt;", document)
        self.assertNotIn("visible cleanup <failure&>", document)
        self.assertIn("probe: visible primary failure", document)
        self.assertNotIn("hidden secondary failure", document)

    def test_json_and_html_reports_do_not_contain_fake_pat(self) -> None:
        fake_pat = "github_pat_FAKE_0123456789abcdefghijklmnop"

        def credential_probe(target: dict, policy_path: str) -> dict:
            self.assertEqual(target["env"]["TOKEN"], fake_pat)
            result = fake_probe(target, policy_path)
            result["server_name"] = f"server-{fake_pat}"
            result["protected_decision"]["reason"] = fake_pat
            return result

        with tempfile.TemporaryDirectory() as tmp:
            config = write_manifest(tmp, valid_v2_npm_manifest(required_env=["TOKEN"]))
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            build_live_mcp_eval(
                config_path=str(config),
                out_path=str(json_path),
                html_out_path=str(html_path),
                env_values={"TOKEN": fake_pat},
                command_runner=fake_command_runner,
                probe_runner=credential_probe,
                prerequisite_checker=lambda command: True,
            )
            self.assertNotIn(fake_pat, json_path.read_text(encoding="utf-8"))
            self.assertNotIn(fake_pat, html_path.read_text(encoding="utf-8"))

    def test_atomic_write_failure_preserves_destination_and_removes_temporary_sibling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "report.json"
            destination.write_bytes(b"old-report")
            with patch(
                "traceguard.evidence_publication._write_text_and_sync",
                side_effect=OSError("disk full"),
            ):
                with self.assertRaises(OSError):
                    write_text_atomic(destination, "new-report")
            self.assertEqual(destination.read_bytes(), b"old-report")
            self.assertEqual(list(destination.parent.glob(f".{destination.name}.*.tmp")), [])

    def test_atomic_replace_failure_preserves_destination_and_removes_temporary_sibling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "report.html"
            destination.write_bytes(b"old-report")
            original_replace = evidence_publication.os.replace

            def fail_destination_replace(
                source: object, target: object, **kwargs: object
            ) -> None:
                target_parent = Path(
                    os.readlink(f"/proc/self/fd/{kwargs['dst_dir_fd']}")
                )
                if target_parent / str(target) == destination:
                    raise OSError("replace failed")
                original_replace(source, target, **kwargs)  # type: ignore[arg-type]

            with patch.object(
                evidence_publication.os,
                "replace",
                side_effect=fail_destination_replace,
            ):
                with self.assertRaises(OSError):
                    write_text_atomic(destination, "new-report")
            self.assertEqual(destination.read_bytes(), b"old-report")
            self.assertEqual(list(destination.parent.glob(f".{destination.name}.*.tmp")), [])
            self.assertEqual(
                list(destination.parent.glob(f".{destination.name}.*.source")), []
            )

    def test_report_pair_staging_failure_preserves_both_destinations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            json_path.write_bytes(b"old-json")
            html_path.write_bytes(b"old-html")
            original_write = evidence_publication._write_text_and_sync
            calls = 0

            def fail_second_write(file_handle: object, text: str) -> None:
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise OSError("html staging failed")
                original_write(file_handle, text)

            with patch(
                "traceguard.evidence_publication._write_text_and_sync",
                side_effect=fail_second_write,
            ):
                with self.assertRaisesRegex(OSError, "html staging failed"):
                    build_live_mcp_eval(
                        config_path="demo/live_mcp_targets.json",
                        out_path=str(json_path),
                        html_out_path=str(html_path),
                        command_runner=fake_command_runner,
                        probe_runner=fake_probe,
                    )
            self.assertEqual(json_path.read_bytes(), b"old-json")
            self.assertEqual(html_path.read_bytes(), b"old-html")
            self.assertEqual(list(Path(tmp).glob(".*.tmp")), [])

    def test_report_pair_second_replace_failure_rolls_back_both_destinations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            json_path.write_bytes(b"old-json")
            html_path.write_bytes(b"old-html")
            original_replace = evidence_publication.os.replace
            failed = False

            def fail_second_replace(
                source: object, destination: object, **kwargs: object
            ) -> None:
                nonlocal failed
                destination_parent = Path(
                    os.readlink(f"/proc/self/fd/{kwargs['dst_dir_fd']}")
                )
                if destination_parent / str(destination) == html_path and not failed:
                    failed = True
                    raise OSError("html replace failed")
                original_replace(source, destination, **kwargs)  # type: ignore[arg-type]

            with patch(
                "traceguard.evidence_publication.os.replace",
                side_effect=fail_second_replace,
            ):
                with self.assertRaisesRegex(OSError, "html replace failed"):
                    build_live_mcp_eval(
                        config_path="demo/live_mcp_targets.json",
                        out_path=str(json_path),
                        html_out_path=str(html_path),
                        command_runner=fake_command_runner,
                        probe_runner=fake_probe,
                    )
            self.assertEqual(json_path.read_bytes(), b"old-json")
            self.assertEqual(html_path.read_bytes(), b"old-html")
            self.assertEqual(list(Path(tmp).glob(".*.tmp")), [])

    def test_atomic_write_fsyncs_parent_directory_after_replace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "report.json"
            original_open = evidence_publication.os.open
            original_fsync = evidence_publication.os.fsync
            directory_fds: list[int] = []
            fsynced_fds: list[int] = []

            def recording_open(
                path: object, flags: int, *args: object, **kwargs: object
            ) -> int:
                descriptor = original_open(path, flags, *args, **kwargs)  # type: ignore[arg-type]
                if Path(path) == destination.parent:
                    directory_fds.append(descriptor)
                return descriptor

            def recording_fsync(descriptor: int) -> None:
                fsynced_fds.append(descriptor)
                original_fsync(descriptor)

            with patch(
                "traceguard.evidence_publication.os.open", side_effect=recording_open
            ), patch(
                "traceguard.evidence_publication.os.fsync", side_effect=recording_fsync
            ):
                write_text_atomic(destination, "new-report")
            self.assertTrue(directory_fds)
            self.assertTrue(set(directory_fds).issubset(fsynced_fds))

    def test_build_live_eval_preserves_other_rows_when_one_probe_fails(self) -> None:
        def failing_probe(target: dict, policy_path: str) -> dict:
            if target["name"] == "official-memory":
                raise RuntimeError("startup failed")
            return fake_probe(target, policy_path)

        report = build_live_mcp_eval(
            config_path="demo/live_mcp_targets.json",
            command_runner=fake_command_runner,
            probe_runner=failing_probe,
            prerequisite_checker=lambda command: True,
        )

        self.assertEqual(len(report["targets"]), 6)
        self.assertEqual(report["summary"]["passed_count"], 4)
        self.assertEqual(report["summary"]["failed_count"], 1)
        self.assertEqual(report["summary"]["skipped_count"], 1)
        self.assertFalse(report["summary"]["all_passed"])
        failed = next(row for row in report["targets"] if row["status"] == "failed")
        self.assertEqual(failed["error"]["stage"], "probe")
        self.assertEqual(failed["error"]["type"], "RuntimeError")
        self.assertIn("startup failed", failed["error"]["message"])

    def test_build_live_eval_rejects_incomplete_probe_evidence(self) -> None:
        for evidence_failure in ("missing_provenance", "drift"):
            with self.subTest(evidence_failure=evidence_failure):
                def incomplete_probe(target: dict, policy_path: str) -> dict:
                    result = fake_probe(target, policy_path)
                    if evidence_failure == "missing_provenance":
                        result["tools_list_hash"] = ""
                        result["tool_provenance"] = []
                    else:
                        result["drift_result"] = {"checked": True, "has_drift": True}
                    return result

                report = build_live_mcp_eval(
                    config_path="demo/live_mcp_targets.json",
                    command_runner=fake_command_runner,
                    probe_runner=incomplete_probe,
                    prerequisite_checker=lambda command: True,
                )

                self.assertEqual(report["summary"]["passed_count"], 0)
                self.assertFalse(report["summary"]["all_passed"])
                failed_rows = [row for row in report["targets"] if row["status"] == "failed"]
                self.assertEqual(len(failed_rows), 5)
                self.assertTrue(all(row["error"]["stage"] == "evidence_validation" for row in failed_rows))

    def test_optional_missing_or_empty_credential_is_skipped(self) -> None:
        for env_values in ({}, {"GITHUB_TOKEN": ""}):
            with self.subTest(env_values=env_values), tempfile.TemporaryDirectory() as tmp:
                config = write_manifest(
                    tmp,
                    valid_v2_npm_manifest(required=False, required_env=["GITHUB_TOKEN"]),
                )
                with patch.dict(os.environ, {}, clear=True):
                    report = build_live_mcp_eval(
                        config_path=str(config),
                        env_values=env_values,
                        command_runner=fake_command_runner,
                        probe_runner=fake_probe,
                        prerequisite_checker=lambda command: True,
                    )

                self.assertEqual(report["targets"][0]["status"], "skipped")
                self.assertEqual(report["targets"][0]["credential_state"], "missing")
                self.assertTrue(report["summary"]["all_required_passed"])
                self.assertTrue(report["summary"]["all_passed"])

    def test_probe_error_redacts_loaded_secret_before_truncation(self) -> None:
        secret = "unit-secret"

        def rejected_probe(target: dict, policy_path: str) -> dict:
            safe_runtime_keys = {
                "PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "XDG_CACHE_HOME"
            }
            self.assertEqual(target["env"]["GITHUB_TOKEN"], secret)
            self.assertEqual(set(target["env"]) - safe_runtime_keys, {"GITHUB_TOKEN"})
            self.assertNotIn("UNDECLARED_TEST_SECRET", target["env"])
            raise RuntimeError("authorization unit-secret rejected " + "x" * 600)

        with tempfile.TemporaryDirectory() as tmp, patch.dict(
            os.environ,
            {"UNDECLARED_TEST_SECRET": "must-not-forward"},
            clear=False,
        ):
            config = write_manifest(
                tmp,
                valid_v2_npm_manifest(required=False, required_env=["GITHUB_TOKEN"]),
            )
            report = build_live_mcp_eval(
                config_path=str(config),
                env_values={"GITHUB_TOKEN": secret},
                command_runner=fake_command_runner,
                probe_runner=rejected_probe,
                prerequisite_checker=lambda command: True,
            )

        encoded = json.dumps(report)
        self.assertNotIn(secret, encoded)
        self.assertEqual(report["targets"][0]["status"], "failed")
        self.assertEqual(len(report["targets"][0]["error"]["message"]), 500)
        self.assertFalse(report["summary"]["all_passed"])

    def test_preflight_error_redacts_declared_process_fallback_secret(self) -> None:
        secret = "process-secret"

        def failing_prerequisite(command: str) -> bool:
            raise RuntimeError(f"launcher rejected token {secret}")

        with tempfile.TemporaryDirectory() as tmp:
            config = write_manifest(
                tmp,
                valid_v2_npm_manifest(required_env=["GITHUB_TOKEN"]),
            )
            with patch.dict(os.environ, {"GITHUB_TOKEN": secret}, clear=True):
                report = build_live_mcp_eval(
                    config_path=str(config),
                    env_values={},
                    command_runner=fake_command_runner,
                    probe_runner=fake_probe,
                    prerequisite_checker=failing_prerequisite,
                )

        encoded = json.dumps(report)
        self.assertNotIn(secret, encoded)
        self.assertNotIn("env", report["targets"][0])
        self.assertEqual(report["targets"][0]["error"]["stage"], "preflight")

    def test_required_and_optional_missing_prerequisite_have_distinct_states(self) -> None:
        payload = valid_v2_npm_manifest(required=True)
        optional = copy.deepcopy(payload["targets"][0])
        optional["name"] = "optional-filesystem"
        optional["required"] = False
        payload["targets"].append(optional)
        with tempfile.TemporaryDirectory() as tmp:
            config = write_manifest(tmp, payload)
            report = build_live_mcp_eval(
                config_path=str(config),
                command_runner=fake_command_runner,
                probe_runner=fake_probe,
                prerequisite_checker=lambda command: False,
            )

        required, optional = report["targets"]
        self.assertEqual((required["status"], required["error"]["stage"]), ("failed", "preflight"))
        self.assertEqual(optional["status"], "skipped")
        self.assertEqual(optional["error"]["stage"], "preflight")

    def test_summary_reports_three_states_by_requiredness(self) -> None:
        payload = valid_v2_npm_manifest(required=True)
        required_failed = copy.deepcopy(payload["targets"][0])
        required_failed["name"] = "required-failed"
        optional_failed = copy.deepcopy(payload["targets"][0])
        optional_failed.update(name="optional-failed", required=False)
        optional_skipped = copy.deepcopy(payload["targets"][0])
        optional_skipped.update(
            name="optional-skipped",
            required=False,
            package_ecosystem="pypi",
            package_name="mcp-server-fetch",
            requested_version="2026.7.10",
            command="uvx",
            args=["--with", "mcp==1.2.0", "--from", "mcp-server-fetch==2026.7.10", "mcp-server-fetch"],
        )
        payload["targets"].extend([required_failed, optional_failed, optional_skipped])

        def probe(target: dict, policy_path: str) -> dict:
            if target["name"].endswith("failed"):
                raise RuntimeError("probe failed")
            return fake_probe(target, policy_path)

        with tempfile.TemporaryDirectory() as tmp:
            config = write_manifest(tmp, payload)
            report = build_live_mcp_eval(
                config_path=str(config),
                command_runner=fake_command_runner,
                probe_runner=probe,
                prerequisite_checker=lambda command: command != "uvx",
            )

        expected = {
            "passed_count": 1,
            "failed_count": 2,
            "skipped_count": 1,
            "required_passed_count": 1,
            "required_failed_count": 1,
            "optional_passed_count": 0,
            "optional_failed_count": 1,
            "optional_skipped_count": 1,
            "all_required_passed": False,
            "all_passed": False,
        }
        for key, value in expected.items():
            self.assertEqual(report["summary"][key], value, key)

    def test_env_file_values_override_process_env_and_only_declared_values_reach_probe(self) -> None:
        captured: list[dict] = []
        with tempfile.TemporaryDirectory() as tmp:
            config = write_manifest(
                tmp,
                valid_v2_npm_manifest(required_env=["TOKEN", "FALLBACK"]),
            )
            env_file = Path(tmp) / "credentials.env"
            env_file.write_text("TOKEN=file-value\nUNDECLARED=hidden\n", encoding="utf-8")
            env_file.chmod(0o600)
            with patch.dict(os.environ, {"TOKEN": "process-value", "FALLBACK": "fallback-value"}):
                report = build_live_mcp_eval(
                    config_path=str(config),
                    env_file=str(env_file),
                    command_runner=fake_command_runner,
                    probe_runner=lambda target, policy: captured.append(target) or fake_probe(target, policy),
                    prerequisite_checker=lambda command: True,
                )

        process_env = captured[0]["env"]
        self.assertEqual(
            {name: process_env[name] for name in ("TOKEN", "FALLBACK")},
            {"TOKEN": "file-value", "FALLBACK": "fallback-value"},
        )
        self.assertLessEqual(
            set(process_env),
            {"TOKEN", "FALLBACK", "PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "XDG_CACHE_HOME"},
        )
        self.assertNotIn("env", report["targets"][0])
        self.assertNotIn("file-value", json.dumps(report))

    def test_live_probe_uses_strict_allowlisted_process_environment(self) -> None:
        captured: list[dict] = []
        payload = valid_v2_npm_manifest(required_env=["TOKEN"])
        payload["targets"][0]["env"] = {"TARGET_RUNTIME": "enabled"}
        with tempfile.TemporaryDirectory() as tmp:
            config = write_manifest(tmp, payload)
            with patch.dict(
                os.environ,
                {
                    "TOKEN": "declared-secret",
                    "PATH": "/runtime/bin",
                    "HOME": "/runtime/home",
                    "UNDECLARED_REVIEW_SECRET": "parent-secret",
                    "AWS_SECRET_ACCESS_KEY": "aws-secret",
                },
                clear=True,
            ):
                report = build_live_mcp_eval(
                    config_path=str(config),
                    command_runner=fake_command_runner,
                    probe_runner=lambda target, policy: captured.append(target) or fake_probe(target, policy),
                    prerequisite_checker=lambda command: True,
                )

        probe_target = captured[0]
        self.assertFalse(probe_target["inherit_env"])
        self.assertTrue(probe_target["suppress_stderr"])
        self.assertEqual(
            probe_target["env"],
            {
                "PATH": "/runtime/bin",
                "HOME": "/runtime/home",
                "TARGET_RUNTIME": "enabled",
                "TOKEN": "declared-secret",
            },
        )
        self.assertNotIn("UNDECLARED_REVIEW_SECRET", probe_target["env"])
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", probe_target["env"])
        self.assertNotIn("env", report["targets"][0])

    def test_env_file_error_only_fails_targets_that_need_credentials(self) -> None:
        payload = valid_v2_npm_manifest(required=True, required_env=["TOKEN"])
        no_credentials = copy.deepcopy(payload["targets"][0])
        no_credentials.update(name="no-credentials", required_env=[])
        payload["targets"].append(no_credentials)
        with tempfile.TemporaryDirectory() as tmp:
            config = write_manifest(tmp, payload)
            env_file = Path(tmp) / "credentials.env"
            env_file.write_text("TOKEN=unit-secret\n", encoding="utf-8")
            env_file.chmod(0o644)
            report = build_live_mcp_eval(
                config_path=str(config),
                env_file=str(env_file),
                command_runner=fake_command_runner,
                probe_runner=fake_probe,
                prerequisite_checker=lambda command: True,
            )

        self.assertEqual(report["targets"][0]["error"]["stage"], "env_load")
        self.assertEqual(report["targets"][0]["status"], "failed")
        self.assertEqual(report["targets"][1]["status"], "passed")
        self.assertNotIn(str(Path.home()), json.dumps(report))

    def test_oci_tag_digest_resolution_matches_manifest(self) -> None:
        payload = valid_v2_oci_manifest()
        digest = payload["targets"][0]["image_digest"]
        commands: list[list[str]] = []

        def runner(command: list[str]) -> str:
            commands.append(command)
            if command[:4] == ["docker", "buildx", "imagetools", "inspect"]:
                return f"Name: image\nDigest: sha256:{digest.removeprefix('sha256:').upper()}\n"
            if command[:2] == ["docker", "inspect"]:
                raise subprocess.CalledProcessError(
                    1, command, stderr="Error: No such container: completed-probe"
                )
            return "test-runtime 1.0"

        with tempfile.TemporaryDirectory() as tmp:
            config = write_manifest(tmp, payload)
            report = build_live_mcp_eval(
                config_path=str(config),
                command_runner=runner,
                probe_runner=fake_probe,
                prerequisite_checker=lambda command: True,
            )

        self.assertEqual(report["targets"][0]["status"], "passed")
        self.assertEqual(report["targets"][0]["resolved_version"], "v1.6.0")
        self.assertEqual(report["targets"][0]["image_digest"], digest)
        self.assertIn(["docker", "buildx", "imagetools", "inspect", "ghcr.io/github/github-mcp-server:v1.6.0"], commands)
        self.assertIn(
            ["docker", "pull", f"ghcr.io/github/github-mcp-server@{digest}"],
            commands,
        )

    def test_oci_pull_auth_failure_is_not_retried(self) -> None:
        payload = valid_v2_oci_manifest()
        digest = payload["targets"][0]["image_digest"]
        pull_calls = 0
        sleeps: list[float] = []

        def runner(command: list[str]) -> str:
            nonlocal pull_calls
            if command[:4] == ["docker", "buildx", "imagetools", "inspect"]:
                return f"Digest: {digest}"
            if command[:2] == ["docker", "pull"]:
                pull_calls += 1
                raise subprocess.CalledProcessError(
                    1,
                    command,
                    stderr="HTTP 401 unauthorized",
                )
            return "test-runtime 1.0"

        with tempfile.TemporaryDirectory() as tmp:
            config = write_manifest(tmp, payload)
            report = build_live_mcp_eval(
                config_path=str(config),
                command_runner=runner,
                probe_runner=fake_probe,
                prerequisite_checker=lambda command: True,
                sleep_runner=sleeps.append,
            )

        self.assertEqual(pull_calls, 1)
        self.assertEqual(sleeps, [])
        self.assertEqual(report["targets"][0]["status"], "failed")
        self.assertEqual(report["targets"][0]["error"]["stage"], "image_resolution")
        self.assertNotIn("HTTP 401", json.dumps(report))

    def test_oci_digest_mismatch_is_image_resolution_failure(self) -> None:
        payload = valid_v2_oci_manifest()
        with tempfile.TemporaryDirectory() as tmp:
            config = write_manifest(tmp, payload)
            report = build_live_mcp_eval(
                config_path=str(config),
                command_runner=lambda command: "Digest: sha256:" + "b" * 64,
                probe_runner=fake_probe,
                prerequisite_checker=lambda command: True,
            )

        self.assertEqual(report["targets"][0]["status"], "failed")
        self.assertEqual(report["targets"][0]["error"]["stage"], "image_resolution")

    def test_oci_image_inspection_retries_timeout_once(self) -> None:
        payload = valid_v2_oci_manifest()
        digest = payload["targets"][0]["image_digest"]
        inspect_calls = 0
        sleeps: list[float] = []

        def runner(command: list[str]) -> str:
            nonlocal inspect_calls
            if command[:4] == ["docker", "buildx", "imagetools", "inspect"]:
                inspect_calls += 1
                if inspect_calls == 1:
                    raise TimeoutError()
                return f"Digest: {digest}"
            if command[:2] == ["docker", "inspect"]:
                raise subprocess.CalledProcessError(
                    1, command, stderr="Error: No such container: completed-probe"
                )
            return "test-runtime 1.0"

        with tempfile.TemporaryDirectory() as tmp:
            config = write_manifest(tmp, payload)
            report = build_live_mcp_eval(
                config_path=str(config),
                command_runner=runner,
                probe_runner=fake_probe,
                prerequisite_checker=lambda command: True,
                sleep_runner=sleeps.append,
            )

        self.assertEqual(inspect_calls, 2)
        self.assertEqual(sleeps, [0.25])
        self.assertEqual(report["targets"][0]["status"], "passed")

    def test_transient_metadata_errors_retry_once(self) -> None:
        markers = (
            "timeout",
            "connection reset",
            "HTTP 429",
            "HTTP 503",
            "429 Too Many Requests",
            "500 Service Unavailable",
            "501 Not Implemented",
            "502 Service Unavailable",
            "503 Service Unavailable",
            "504 Service Unavailable",
            "599 Network Connect Timeout",
        )
        for marker in markers:
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as tmp:
                config = write_manifest(tmp, valid_v2_npm_manifest())
                calls = 0
                sleeps: list[float] = []

                def runner(command: list[str]) -> str:
                    nonlocal calls
                    if command[:2] == ["npm", "view"]:
                        calls += 1
                        if calls == 1:
                            raise RuntimeError(marker)
                        return '"2026.7.10"'
                    return "test-runtime 1.0"

                report = build_live_mcp_eval(
                    config_path=str(config),
                    command_runner=runner,
                    probe_runner=fake_probe,
                    prerequisite_checker=lambda command: True,
                    sleep_runner=sleeps.append,
                )
                self.assertEqual(calls, 2)
                self.assertEqual(sleeps, [0.25])
                self.assertEqual(report["targets"][0]["status"], "passed")

    def test_called_process_error_stream_markers_are_retried_without_reporting_streams(self) -> None:
        cases = (
            (b"HTTP 503 registry unavailable", b""),
            (b"", "429 Too Many Requests"),
        )
        for stdout, stderr in cases:
            with self.subTest(stdout=stdout, stderr=stderr), tempfile.TemporaryDirectory() as tmp:
                config = write_manifest(tmp, valid_v2_npm_manifest())
                calls = 0
                sleeps: list[float] = []

                def runner(command: list[str]) -> str:
                    nonlocal calls
                    if command[:2] == ["npm", "view"]:
                        calls += 1
                        if calls == 1:
                            raise subprocess.CalledProcessError(
                                1,
                                command,
                                output=stdout,
                                stderr=stderr,
                            )
                        return '"2026.7.10"'
                    return "test-runtime 1.0"

                report = build_live_mcp_eval(
                    config_path=str(config),
                    command_runner=runner,
                    probe_runner=fake_probe,
                    prerequisite_checker=lambda command: True,
                    sleep_runner=sleeps.append,
                )

                self.assertEqual(calls, 2)
                self.assertEqual(sleeps, [0.25])
                self.assertEqual(report["targets"][0]["status"], "passed")
                self.assertNotIn("registry unavailable", json.dumps(report))
                self.assertNotIn("Too Many Requests", json.dumps(report))

    def test_embedded_5xx_like_numbers_are_not_retried(self) -> None:
        for marker in ("1500 Server Error", "5999 Network Error"):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as tmp:
                config = write_manifest(tmp, valid_v2_npm_manifest())
                calls = 0
                sleeps: list[float] = []

                def runner(command: list[str]) -> str:
                    nonlocal calls
                    if command[:2] == ["npm", "view"]:
                        calls += 1
                        raise RuntimeError(marker)
                    return "test-runtime 1.0"

                report = build_live_mcp_eval(
                    config_path=str(config),
                    command_runner=runner,
                    probe_runner=fake_probe,
                    prerequisite_checker=lambda command: True,
                    sleep_runner=sleeps.append,
                )

                self.assertEqual(calls, 1)
                self.assertEqual(sleeps, [])
                self.assertEqual(report["targets"][0]["status"], "failed")

    def test_auth_and_probe_errors_are_not_retried(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = write_manifest(tmp, valid_v2_npm_manifest())
            metadata_calls = 0

            def auth_runner(command: list[str]) -> str:
                nonlocal metadata_calls
                if command[:2] == ["npm", "view"]:
                    metadata_calls += 1
                    raise RuntimeError("401 unauthorized")
                return "test-runtime 1.0"

            report = build_live_mcp_eval(
                config_path=str(config),
                command_runner=auth_runner,
                probe_runner=fake_probe,
                prerequisite_checker=lambda command: True,
            )
            self.assertEqual(metadata_calls, 1)
            self.assertEqual(report["targets"][0]["status"], "failed")

            probe_calls = 0

            def failing_probe(target: dict, policy: str) -> dict:
                nonlocal probe_calls
                probe_calls += 1
                raise RuntimeError("timeout")

            build_live_mcp_eval(
                config_path=str(config),
                command_runner=fake_command_runner,
                probe_runner=failing_probe,
                prerequisite_checker=lambda command: True,
            )
            self.assertEqual(probe_calls, 1)


class LiveMCPCLITests(unittest.TestCase):
    def args(self) -> Namespace:
        return Namespace(
            config="demo/live_mcp_targets.json",
            policy="policies/default.yaml",
            out="live.json",
            html_out="live.html",
            env_file="credentials.env",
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

    def test_live_mcp_cli_passes_env_file_and_optional_skip_exits_zero(self) -> None:
        report = {"summary": {"all_passed": True}, "targets": [{"status": "skipped"}]}
        with patch("traceguard.cli.build_live_mcp_eval", return_value=report) as builder:
            with redirect_stdout(io.StringIO()):
                cli._live_mcp_eval(self.args())
        self.assertEqual(builder.call_args.kwargs["env_file"], "credentials.env")

    def test_live_mcp_parser_accepts_env_file_and_passes_it_to_builder(self) -> None:
        report = {"summary": {"all_passed": True}, "targets": []}
        argv = [
            "traceguard", "live-mcp-eval", "--config", "manifest.json",
            "--env-file", ".env.live-mcp",
        ]
        with patch.object(cli.sys, "argv", argv), patch(
            "traceguard.cli.build_live_mcp_eval", return_value=report
        ) as builder, redirect_stdout(io.StringIO()):
            cli.main()
        self.assertEqual(builder.call_args.kwargs["env_file"], ".env.live-mcp")

    def test_live_mcp_cli_supports_legacy_namespace_without_env_file(self) -> None:
        args = self.args()
        del args.env_file
        report = {"summary": {"all_passed": True}, "targets": []}
        with patch("traceguard.cli.build_live_mcp_eval", return_value=report) as builder:
            with redirect_stdout(io.StringIO()):
                cli._live_mcp_eval(args)
        self.assertIsNone(builder.call_args.kwargs["env_file"])

    def test_live_mcp_cli_secret_failure_exits_two(self) -> None:
        report = {"summary": {"all_passed": False}, "targets": [{"status": "failed"}]}
        with patch("traceguard.cli.build_live_mcp_eval", return_value=report):
            with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as raised:
                cli._live_mcp_eval(self.args())
        self.assertEqual(raised.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
