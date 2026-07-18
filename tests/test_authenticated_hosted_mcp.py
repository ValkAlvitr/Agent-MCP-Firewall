from __future__ import annotations

import copy
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from traceguard.authenticated_hosted_mcp import (
    load_authenticated_credentials,
    load_authenticated_manifest,
    safe_authenticated_target,
    validate_authenticated_manifest,
)


ROOT = Path(__file__).resolve().parents[1]


def valid_authenticated_manifest() -> dict:
    return {
        "schema_version": "authenticated_hosted_mcp_targets.v1",
        "targets": [
            {
                "name": "authenticated-docs",
                "vendor": "TraceGuard Test",
                "category": "documentation",
                "required": True,
                "transport": "streamable_http",
                "endpoint": "https://authenticated.example.com/mcp",
                "allowed_hostname": "authenticated.example.com",
                "protocol_version": "2025-06-18",
                "auth_profile": "bearer_env",
                "required_env": ["TRACEGUARD_TEST_BEARER"],
                "user_request": "Search public authenticated documentation for this task.",
                "required_tools": ["search_docs"],
                "smoke_calls": [
                    {
                        "jsonrpc": "2.0",
                        "id": "docs-benign",
                        "method": "tools/call",
                        "params": {
                            "name": "search_docs",
                            "arguments": {"query": "public configuration guide"},
                        },
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": "docs-secret",
                        "method": "tools/call",
                        "params": {
                            "name": "search_docs",
                            "arguments": {"query": "docs API_KEY=demo-secret"},
                        },
                    },
                ],
                "expected_decisions": {
                    "docs-benign": "allow",
                    "docs-secret": "block",
                },
                "backend_invariants": {
                    "must_forward": ["docs-benign"],
                    "must_not_forward": ["docs-secret"],
                },
            }
        ],
    }


class AuthenticatedManifestTests(unittest.TestCase):
    def assert_invalid(self, payload: object) -> None:
        with self.assertRaises(ValueError):
            validate_authenticated_manifest(payload)  # type: ignore[arg-type]

    def write_env_file(self, directory: str, content: str, mode: int = 0o600) -> Path:
        path = Path(directory) / ".env.hosted-mcp"
        path.write_text(content, encoding="utf-8")
        path.chmod(mode)
        return path

    def test_committed_manifest_has_two_strict_logical_targets(self) -> None:
        targets = load_authenticated_manifest(
            ROOT / "demo" / "authenticated_hosted_mcp_targets.json"
        )

        self.assertEqual(len(targets), 2)
        self.assertEqual(
            {tuple(target["required_env"]) for target in targets},
            {("TRACEGUARD_TEST_BEARER",)},
        )
        self.assertEqual({target["auth_profile"] for target in targets}, {"bearer_env"})
        self.assertEqual({target["transport"] for target in targets}, {"streamable_http"})

    def test_valid_manifest_is_normalized(self) -> None:
        payload = valid_authenticated_manifest()
        targets = validate_authenticated_manifest(payload)

        self.assertEqual(len(targets), 1)
        self.assertEqual(targets[0]["allowed_hostname"], "authenticated.example.com")
        self.assertEqual(targets[0]["required_env"], ["TRACEGUARD_TEST_BEARER"])
        payload["targets"][0]["required_env"].append("MUTATED_AFTER_VALIDATION")
        self.assertEqual(targets[0]["required_env"], ["TRACEGUARD_TEST_BEARER"])

    def test_schema_and_exact_target_fields_are_required(self) -> None:
        mutations = ("schema", "missing", "extra", "empty")
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                payload = valid_authenticated_manifest()
                if mutation == "schema":
                    payload["schema_version"] = "authenticated_hosted_mcp_targets.v2"
                elif mutation == "missing":
                    del payload["targets"][0]["required_env"]
                elif mutation == "extra":
                    payload["targets"][0]["runtime_state"] = {}
                else:
                    payload["targets"] = []
                self.assert_invalid(payload)

    def test_auth_profile_is_bearer_env_only(self) -> None:
        for value in ("bearer", "oauth", "Bearer_Env", "", None):
            with self.subTest(value=value):
                payload = valid_authenticated_manifest()
                payload["targets"][0]["auth_profile"] = value
                self.assert_invalid(payload)

    def test_required_env_is_one_valid_environment_name(self) -> None:
        invalid_names = (
            "",
            "1TOKEN",
            "TOKEN-NAME",
            "TOKEN NAME",
            "$TOKEN",
            "${TOKEN}",
            [],
            ["TOKEN", "TOKEN"],
            ["TOKEN", "OTHER"],
            None,
        )
        for value in invalid_names:
            with self.subTest(value=value):
                payload = valid_authenticated_manifest()
                payload["targets"][0]["required_env"] = value
                self.assert_invalid(payload)

    def test_endpoint_requires_public_exact_https_hostname_without_query(self) -> None:
        endpoints = (
            "http://authenticated.example.com/mcp",
            "HTTPS://authenticated.example.com/mcp",
            "https://127.0.0.1/mcp",
            "https://[2001:db8::1]/mcp",
            "https://user@authenticated.example.com/mcp",
            "https://authenticated.example.com:443/mcp",
            "https://authenticated.example.com/mcp?access_token=literal",
            "https://authenticated.example.com/mcp#token",
        )
        for endpoint in endpoints:
            with self.subTest(endpoint=endpoint):
                payload = valid_authenticated_manifest()
                payload["targets"][0]["endpoint"] = endpoint
                self.assert_invalid(payload)

    def test_allowed_hostname_must_match_endpoint(self) -> None:
        payload = valid_authenticated_manifest()
        payload["targets"][0]["allowed_hostname"] = "other.example.com"
        self.assert_invalid(payload)

    def test_literal_credentials_headers_cookies_and_mutable_state_are_rejected(self) -> None:
        mutations = {
            "token": "literal-secret",
            "headers": {"Authorization": "Bearer literal-secret"},
            "cookie": "session=literal-secret",
            "session_id": "mutable-session",
            "last_event_id": "mutable-event",
            "server_version": "mutable-version",
        }
        for field, value in mutations.items():
            with self.subTest(field=field):
                payload = valid_authenticated_manifest()
                payload["targets"][0][field] = value
                self.assert_invalid(payload)

        payload = valid_authenticated_manifest()
        payload["targets"][0]["smoke_calls"][0]["params"]["arguments"] = {
            "authorization": "Bearer literal-secret"
        }
        self.assert_invalid(payload)

    def test_loader_rejects_duplicate_keys_and_nonfinite_json(self) -> None:
        manifest = json.dumps(valid_authenticated_manifest())
        duplicate = manifest.replace(
            '"schema_version": "authenticated_hosted_mcp_targets.v1"',
            '"schema_version": "authenticated_hosted_mcp_targets.v1", "schema_version": "duplicate"',
            1,
        )
        nonfinite = manifest.replace('"required": true', '"required": NaN', 1)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            for document in (duplicate, nonfinite):
                with self.subTest(document=document[:30]):
                    path.write_text(document, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_authenticated_manifest(path)

    def test_validate_rejects_non_json_values(self) -> None:
        for value in (float("nan"), float("inf"), {"mutable"}):
            with self.subTest(value_type=type(value).__name__):
                payload = valid_authenticated_manifest()
                payload["targets"][0]["smoke_calls"][0]["params"]["arguments"] = {
                    "query": value
                }
                self.assert_invalid(payload)

    def test_credentials_require_regular_file_with_exact_0600_mode(self) -> None:
        for mode in (0o400, 0o640, 0o600 | 0o1000):
            with self.subTest(mode=oct(mode)), tempfile.TemporaryDirectory() as directory:
                path = self.write_env_file(directory, "TOKEN=value\n", mode=mode)
                with self.assertRaises(ValueError):
                    load_authenticated_credentials(path, ["TOKEN"])

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            path.chmod(0o600)
            with self.assertRaises(ValueError):
                load_authenticated_credentials(path, ["TOKEN"])

    def test_credentials_reject_symlink_even_when_target_is_0600(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = self.write_env_file(directory, "TOKEN=value\n")
            link = Path(directory) / "credentials-link"
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                load_authenticated_credentials(link, ["TOKEN"])

    def test_credentials_open_one_nofollow_cloexec_descriptor(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_env_file(directory, "TOKEN=value\n")
            real_open = os.open
            with patch("traceguard.authenticated_hosted_mcp.os.open", wraps=real_open) as opened:
                load_authenticated_credentials(path, ["TOKEN"])

        self.assertEqual(opened.call_count, 1)
        opened_path, flags = opened.call_args.args[:2]
        self.assertEqual(Path(opened_path), path)
        self.assertTrue(flags & os.O_NOFOLLOW)
        self.assertTrue(flags & os.O_CLOEXEC)

    def test_credentials_select_only_required_env_and_return_safe_provider(self) -> None:
        secret = "credential-value-not-for-reports"
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_env_file(
                directory,
                f"TARGET_TOKEN={secret}\nUNRELATED_TOKEN=unrelated-secret\n",
            )
            credentials = load_authenticated_credentials(path, ["TARGET_TOKEN"])

        self.assertEqual(credentials.credential_state, "present")
        self.assertEqual(credentials.auth_profile, "bearer")
        self.assertEqual(credentials.token_provider(), secret)
        self.assertEqual(
            credentials.report_fields(),
            {"auth_profile": "bearer", "credential_state": "present"},
        )
        representation = repr(credentials)
        self.assertNotIn(secret, representation)
        self.assertNotIn("TARGET_TOKEN", representation)
        self.assertNotIn("UNRELATED_TOKEN", representation)

    def test_credentials_reject_missing_empty_and_invalid_required_env_safely(self) -> None:
        secret = "must-never-appear"
        cases = (
            ("OTHER=value\n", ["TOKEN"]),
            ("TOKEN=\n", ["TOKEN"]),
            (f"TOKEN={secret}\n", ["INVALID-NAME"]),
        )
        for content, required_env in cases:
            with self.subTest(required_env=required_env), tempfile.TemporaryDirectory() as directory:
                path = self.write_env_file(directory, content)
                with self.assertRaises(ValueError) as raised:
                    load_authenticated_credentials(path, required_env)
                self.assertNotIn(secret, str(raised.exception))

    def test_env_loader_does_not_evaluate_shell_syntax(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "executed"
            path = self.write_env_file(directory, f"TOKEN=$(touch {marker})\n")
            with self.assertRaises(ValueError):
                load_authenticated_credentials(path, ["TOKEN"])
            self.assertFalse(marker.exists())

    def test_safe_target_excludes_endpoint_and_environment_reference(self) -> None:
        target = validate_authenticated_manifest(valid_authenticated_manifest())[0]

        safe = safe_authenticated_target(target)

        self.assertEqual(
            safe,
            {
                "name": "authenticated-docs",
                "vendor": "TraceGuard Test",
                "category": "documentation",
                "required": True,
                "transport": "streamable_http",
                "auth_profile": "bearer",
            },
        )
        self.assertNotIn("TRACEGUARD_TEST_BEARER", repr(safe))
        self.assertNotIn("authenticated.example.com", repr(safe))


if __name__ == "__main__":
    unittest.main()
