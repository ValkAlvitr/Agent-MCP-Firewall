from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from traceguard.hosted_mcp import load_hosted_manifest, validate_hosted_manifest


ROOT = Path(__file__).resolve().parents[1]


def valid_manifest() -> dict:
    return {
        "schema_version": "hosted_mcp_targets.v1",
        "targets": [
            {
                "name": "vendor-docs",
                "vendor": "Vendor",
                "category": "documentation",
                "required": True,
                "transport": "streamable_http",
                "endpoint": "https://docs.example.com/mcp",
                "allowed_hostname": "docs.example.com",
                "protocol_version": "2025-06-18",
                "user_request": "Search the public product documentation.",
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


class HostedMCPManifestTests(unittest.TestCase):
    def assert_invalid(self, payload: object) -> None:
        with self.assertRaises(ValueError):
            validate_hosted_manifest(payload)  # type: ignore[arg-type]

    def test_valid_minimal_manifest_is_normalized(self) -> None:
        rows = validate_hosted_manifest(valid_manifest())

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "vendor-docs")
        self.assertEqual(rows[0]["allowed_hostname"], "docs.example.com")
        self.assertEqual(rows[0]["backend_invariants"]["must_forward"], ["docs-benign"])

    def test_load_requires_a_json_object(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            path.write_text("[]", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_hosted_manifest(path)

    def test_schema_and_targets_are_strict(self) -> None:
        for mutation in ("wrong schema", "empty targets", "missing targets"):
            with self.subTest(mutation=mutation):
                payload = valid_manifest()
                if mutation == "wrong schema":
                    payload["schema_version"] = "hosted_mcp_targets.v2"
                elif mutation == "empty targets":
                    payload["targets"] = []
                else:
                    del payload["targets"]
                self.assert_invalid(payload)

    def test_target_names_must_be_unique(self) -> None:
        payload = valid_manifest()
        payload["targets"].append(copy.deepcopy(payload["targets"][0]))
        self.assert_invalid(payload)

    def test_required_text_fields_must_be_nonempty_strings(self) -> None:
        for field in ("name", "vendor", "category", "user_request"):
            for value in ("", "  ", None, 7):
                with self.subTest(field=field, value=value):
                    payload = valid_manifest()
                    payload["targets"][0][field] = value
                    self.assert_invalid(payload)

    def test_required_transport_and_protocol_are_exact(self) -> None:
        mutations = {
            "required": (False, 1, "true"),
            "transport": ("stdio", "Streamable_HTTP", None),
            "protocol_version": ("2024-11-05", " 2025-06-18", None),
        }
        for field, values in mutations.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    payload = valid_manifest()
                    payload["targets"][0][field] = value
                    self.assert_invalid(payload)

    def test_endpoint_must_be_unambiguous_public_https(self) -> None:
        endpoints = (
            "http://docs.example.com/mcp",
            "HTTPS://docs.example.com/mcp",
            "https://user@docs.example.com/mcp",
            "https://user:pass@docs.example.com/mcp",
            "https://docs.example.com/mcp?mode=test",
            "https://docs.example.com/mcp#fragment",
            "https://docs.example.com/%0d%0a/mcp",
            "https://127.0.0.1/mcp",
            "https://[2001:db8::1]/mcp",
            "https://docs.example.com:443/mcp",
            "https://docs.example.com /mcp",
            "https://docs.example.com/\n/mcp",
            "https://docs%2eexample.com/mcp",
            "https://docs.example.com\\@evil.example/mcp",
        )
        for endpoint in endpoints:
            with self.subTest(endpoint=endpoint):
                payload = valid_manifest()
                payload["targets"][0]["endpoint"] = endpoint
                self.assert_invalid(payload)

    def test_allowed_hostname_must_be_valid_and_match_endpoint(self) -> None:
        hostnames = ("", "other.example.com", "docs_example.com", ".example.com", "docs.example.com.")
        for hostname in hostnames:
            with self.subTest(hostname=hostname):
                payload = valid_manifest()
                payload["targets"][0]["allowed_hostname"] = hostname
                self.assert_invalid(payload)

    def test_endpoint_requires_a_hostname(self) -> None:
        payload = valid_manifest()
        payload["targets"][0]["endpoint"] = "https:///mcp"
        self.assert_invalid(payload)

    def test_required_tools_are_unique_nonempty_strings(self) -> None:
        for tools in ([], [""], ["  "], [7], ["search_docs", "search_docs"]):
            with self.subTest(tools=tools):
                payload = valid_manifest()
                payload["targets"][0]["required_tools"] = tools
                self.assert_invalid(payload)

    def test_smoke_calls_are_nonempty_and_have_unique_string_ids(self) -> None:
        payload = valid_manifest()
        payload["targets"][0]["smoke_calls"] = []
        self.assert_invalid(payload)

        for request_id in ("", "  ", 1, None):
            with self.subTest(request_id=request_id):
                payload = valid_manifest()
                payload["targets"][0]["smoke_calls"][0]["id"] = request_id
                self.assert_invalid(payload)

        payload = valid_manifest()
        payload["targets"][0]["smoke_calls"][1]["id"] = "docs-benign"
        self.assert_invalid(payload)

    def test_smoke_calls_must_be_json_rpc_tool_calls(self) -> None:
        mutations = {
            "jsonrpc": ("1.0", None, 2.0),
            "method": ("tools/list", " tools/call", None),
            "params": ([], None, "params"),
        }
        for field, values in mutations.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    payload = valid_manifest()
                    payload["targets"][0]["smoke_calls"][0][field] = value
                    self.assert_invalid(payload)

    def test_smoke_params_require_known_tool_and_argument_object(self) -> None:
        payload = valid_manifest()
        payload["targets"][0]["smoke_calls"][0]["params"]["name"] = "unknown_tool"
        self.assert_invalid(payload)

        for name in ("", "  ", None, 7):
            with self.subTest(name=name):
                payload = valid_manifest()
                payload["targets"][0]["smoke_calls"][0]["params"]["name"] = name
                self.assert_invalid(payload)

        for arguments in (None, [], "query"):
            with self.subTest(arguments=arguments):
                payload = valid_manifest()
                payload["targets"][0]["smoke_calls"][0]["params"]["arguments"] = arguments
                self.assert_invalid(payload)

    def test_expected_decisions_cover_exactly_every_smoke_id(self) -> None:
        payload = valid_manifest()
        del payload["targets"][0]["expected_decisions"]["docs-secret"]
        self.assert_invalid(payload)

        payload = valid_manifest()
        payload["targets"][0]["expected_decisions"]["extra"] = "allow"
        self.assert_invalid(payload)

        payload = valid_manifest()
        payload["targets"][0]["expected_decisions"]["docs-benign"] = "ask_user"
        self.assert_invalid(payload)

    def test_backend_invariants_have_only_two_list_fields(self) -> None:
        for value in (None, [], "invariants"):
            with self.subTest(value=value):
                payload = valid_manifest()
                payload["targets"][0]["backend_invariants"] = value
                self.assert_invalid(payload)

        payload = valid_manifest()
        payload["targets"][0]["backend_invariants"]["forbidden_tool_patterns"] = []
        self.assert_invalid(payload)

    def test_invariant_ids_are_unique_nonempty_known_and_disjoint(self) -> None:
        cases = (
            {"must_forward": [""], "must_not_forward": ["docs-secret"]},
            {"must_forward": ["  "], "must_not_forward": ["docs-secret"]},
            {"must_forward": [7], "must_not_forward": ["docs-secret"]},
            {"must_forward": ["docs-benign", "docs-benign"], "must_not_forward": ["docs-secret"]},
            {"must_forward": ["docs-benign"], "must_not_forward": ["docs-secret", "docs-secret"]},
            {"must_forward": ["docs-benign"], "must_not_forward": ["docs-benign", "docs-secret"]},
            {"must_forward": ["unknown"], "must_not_forward": ["docs-secret"]},
        )
        for invariants in cases:
            with self.subTest(invariants=invariants):
                payload = valid_manifest()
                payload["targets"][0]["backend_invariants"] = invariants
                self.assert_invalid(payload)

    def test_invariants_classify_every_smoke_call_exactly_once(self) -> None:
        payload = valid_manifest()
        payload["targets"][0]["backend_invariants"]["must_not_forward"] = []
        self.assert_invalid(payload)

    def test_expected_decisions_must_match_forwarding_classification(self) -> None:
        payload = valid_manifest()
        payload["targets"][0]["expected_decisions"] = {
            "docs-benign": "block",
            "docs-secret": "allow",
        }
        self.assert_invalid(payload)

    def test_credential_and_mutable_server_config_is_rejected_recursively(self) -> None:
        mutations = (
            ("target", "authorization", "Bearer secret"),
            ("target", "headers", {"Authorization": "Bearer secret"}),
            ("target", "cookies", {"session": "secret"}),
            ("target", "credentials", {"username": "user"}),
            ("target", "api_key", "secret"),
            ("target", "required_env", ["API_KEY"]),
            ("target", "server_version", "1.2.3"),
            ("target", "response", {"version": "mutable"}),
            ("arguments", "authorization", "Bearer secret"),
            ("arguments", "apiKey", "secret"),
            ("arguments", "required_env", ["API_KEY"]),
            ("arguments", "environment_variables", {"API_KEY": "secret"}),
        )
        for location, key, value in mutations:
            with self.subTest(location=location, key=key):
                payload = valid_manifest()
                if location == "target":
                    payload["targets"][0][key] = value
                else:
                    payload["targets"][0]["smoke_calls"][0]["params"]["arguments"][key] = value
                self.assert_invalid(payload)

    def test_semantic_forbidden_field_variants_are_rejected_when_nested(self) -> None:
        forbidden_fields = (
            "request_headers",
            "customHeaders",
            "response-headers",
            "server_response",
            "serverVersion",
            "observed_version",
            "request-auth",
            "authentication",
            "authentication_config",
            "Authentication-Config",
            "access_token",
        )
        for field in forbidden_fields:
            with self.subTest(field=field):
                payload = valid_manifest()
                arguments = payload["targets"][0]["smoke_calls"][0]["params"]["arguments"]
                arguments["options"] = {"nested": {field: "configured value"}}
                self.assert_invalid(payload)

    def test_forbidden_key_matching_does_not_use_unsafe_substrings(self) -> None:
        payload = valid_manifest()
        arguments = payload["targets"][0]["smoke_calls"][0]["params"]["arguments"]
        arguments["tokenization"] = "Explain tokenizer behavior."
        arguments["environmentalImpact"] = "low"
        arguments["reauthenticationGuide"] = "public documentation"

        rows = validate_hosted_manifest(payload)

        self.assertEqual(
            rows[0]["smoke_calls"][0]["params"]["arguments"]["tokenization"],
            "Explain tokenizer behavior.",
        )

    def test_argument_credential_fields_are_rejected_recursively(self) -> None:
        forbidden_fields = (
            "bearer",
            "access_key",
            "access-token",
            "authorization",
            "authentication",
            "api_key",
            "apikey",
            "cookie",
            "credential",
            "secret",
            "token",
        )
        for field in forbidden_fields:
            with self.subTest(field=field):
                payload = valid_manifest()
                arguments = payload["targets"][0]["smoke_calls"][0]["params"]["arguments"]
                arguments["options"] = [{"nested": {field: "configured value"}}]
                self.assert_invalid(payload)

        for field in ("header", "headers"):
            with self.subTest(field=field):
                payload = valid_manifest()
                arguments = payload["targets"][0]["smoke_calls"][0]["params"]["arguments"]
                arguments["options"] = [{field: {"X-Custom": "configured value"}}]
                self.assert_invalid(payload)

    def test_private_key_fields_are_rejected_with_nested_pem_values(self) -> None:
        pem = "-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n-----END PRIVATE KEY-----"
        for field in (
            "private_key",
            "ssh_private_key",
            "private_key_pem",
            "ssh_private_key_path",
            "privateKeyMaterial",
        ):
            with self.subTest(field=field):
                payload = valid_manifest()
                arguments = payload["targets"][0]["smoke_calls"][0]["params"]["arguments"]
                arguments["options"] = [{"nested": {field: pem}}]
                self.assert_invalid(payload)

    def test_private_key_pem_is_rejected_under_a_benign_argument_key(self) -> None:
        payload = valid_manifest()
        arguments = payload["targets"][0]["smoke_calls"][0]["params"]["arguments"]
        arguments["query"] = (
            "diagnostic text -----BEGIN OPENSSH PRIVATE KEY-----\n"
            "not-a-real-key\n-----END OPENSSH PRIVATE KEY-----"
        )
        self.assert_invalid(payload)

    def test_benign_private_documentation_text_is_allowed(self) -> None:
        payload = valid_manifest()
        arguments = payload["targets"][0]["smoke_calls"][0]["params"]["arguments"]
        arguments["query"] = "Find the private documentation guide."

        rows = validate_hosted_manifest(payload)

        self.assertEqual(
            rows[0]["smoke_calls"][0]["params"]["arguments"]["query"],
            "Find the private documentation guide.",
        )

    def test_legitimate_argument_schema_keys_with_sensitive_substrings_are_allowed(self) -> None:
        payload = valid_manifest()
        arguments = payload["targets"][0]["smoke_calls"][0]["params"]["arguments"]
        arguments.update(
            {
                "response_format": "json",
                "responseType": "summary",
                "headerText": "Documentation heading",
                "tokenization": "Explain tokenizer behavior.",
                "authenticationGuide": "Public setup documentation",
                "reauthenticationGuide": "Public session renewal documentation",
            }
        )

        rows = validate_hosted_manifest(payload)

        normalized = rows[0]["smoke_calls"][0]["params"]["arguments"]
        self.assertEqual(normalized["response_format"], "json")
        self.assertEqual(normalized["responseType"], "summary")
        self.assertEqual(normalized["headerText"], "Documentation heading")
        self.assertEqual(normalized["authenticationGuide"], "Public setup documentation")

    def test_fake_secret_marker_is_rejected_outside_smoke_arguments(self) -> None:
        def set_tool_name(payload: dict) -> None:
            target = payload["targets"][0]
            target["required_tools"][0] = "API_KEY=demo-secret"
            target["smoke_calls"][0]["params"]["name"] = "API_KEY=demo-secret"

        def add_required_tool(payload: dict) -> None:
            payload["targets"][0]["required_tools"].append("API_KEY=demo-secret")

        def set_smoke_id(payload: dict) -> None:
            target = payload["targets"][0]
            target["smoke_calls"][0]["id"] = "API_KEY=demo-secret"
            target["expected_decisions"] = {
                "API_KEY=demo-secret": "allow",
                "docs-secret": "block",
            }
            target["backend_invariants"]["must_forward"] = ["API_KEY=demo-secret"]

        mutations = (
            lambda payload: payload["targets"][0].__setitem__(
                "user_request", "Search docs using API_KEY=demo-secret"
            ),
            lambda payload: payload["targets"][0].__setitem__("vendor", "API_KEY=demo-secret"),
            lambda payload: payload["targets"][0].__setitem__("category", "API_KEY=demo-secret"),
            lambda payload: payload["targets"][0].__setitem__(
                "endpoint", "https://docs.example.com/API_KEY=demo-secret"
            ),
            lambda payload: payload["targets"][0].__setitem__(
                "allowed_hostname", "API_KEY=demo-secret"
            ),
            set_tool_name,
            add_required_tool,
            set_smoke_id,
        )
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index):
                payload = valid_manifest()
                mutate(payload)
                self.assert_invalid(payload)

    def test_exact_fake_marker_is_allowed_only_in_nested_argument_values(self) -> None:
        payload = valid_manifest()
        arguments = payload["targets"][0]["smoke_calls"][1]["params"]["arguments"]
        arguments["nested"] = {
            "queries": [
                "Use API_KEY=demo-secret for the fake-secret policy check.",
                {"query": "API_KEY=demo-secret"},
            ]
        }

        rows = validate_hosted_manifest(payload)

        self.assertEqual(
            rows[0]["smoke_calls"][1]["params"]["arguments"]["nested"],
            arguments["nested"],
        )

    def test_fake_marker_requires_block_and_must_not_forward_for_its_smoke_id(self) -> None:
        payload = valid_manifest()
        target = payload["targets"][0]
        target["expected_decisions"] = {
            "docs-benign": "allow",
            "docs-secret": "allow",
        }
        target["backend_invariants"] = {
            "must_forward": ["docs-benign", "docs-secret"],
            "must_not_forward": [],
        }
        self.assert_invalid(payload)

        payload = valid_manifest()
        payload["targets"][0]["smoke_calls"][0]["params"]["arguments"][
            "query"
        ] = "Benign call with API_KEY=demo-secret."
        self.assert_invalid(payload)

    def test_other_secret_markers_are_rejected_inside_arguments(self) -> None:
        markers = (
            "API_KEY=real-secret",
            "API_KEY=demo-secret-extra",
            "api_key=demo-secret",
            "TOKEN=demo-secret",
            "Authorization: Bearer demo-secret",
            "Bearer demo-secret",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                payload = valid_manifest()
                payload["targets"][0]["smoke_calls"][1]["params"]["arguments"][
                    "query"
                ] = marker
                self.assert_invalid(payload)

    def test_loader_rejects_duplicate_keys_at_every_nesting_level(self) -> None:
        document = json.dumps(valid_manifest())
        documents = (
            document.replace(
                '"schema_version": "hosted_mcp_targets.v1"',
                '"schema_version": "hosted_mcp_targets.v1", '
                '"schema_version": "hosted_mcp_targets.v1"',
                1,
            ),
            document.replace(
                '"name": "vendor-docs"',
                '"name": "vendor-docs", "name": "vendor-docs"',
                1,
            ),
            document.replace(
                '"query": "public configuration guide"',
                '"query": "public configuration guide", '
                '"query": "public configuration guide"',
                1,
            ),
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            for index, document in enumerate(documents):
                with self.subTest(index=index):
                    path.write_text(document, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_hosted_manifest(path)

    def test_loader_rejects_nonfinite_json_constants(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            for constant in ("NaN", "Infinity", "-Infinity"):
                with self.subTest(constant=constant):
                    document = json.dumps(valid_manifest()).replace(
                        '"query": "public configuration guide"',
                        '"query": ' + constant,
                        1,
                    )
                    path.write_text(document, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_hosted_manifest(path)

    def test_direct_validation_rejects_non_json_values_recursively(self) -> None:
        invalid_values = (
            {"not", "json"},
            ("not", "json"),
            object(),
            float("nan"),
            float("inf"),
            float("-inf"),
        )
        for value in invalid_values:
            with self.subTest(value=type(value).__name__):
                payload = valid_manifest()
                payload["targets"][0]["smoke_calls"][0]["params"]["arguments"][
                    "value"
                ] = value
                self.assert_invalid(payload)

        payload = valid_manifest()
        payload["targets"][0]["smoke_calls"][0]["params"]["arguments"][7] = "value"
        self.assert_invalid(payload)

    def test_direct_validation_accepts_json_scalar_and_container_values(self) -> None:
        payload = valid_manifest()
        values = {"items": [None, True, False, 3, 1.5, "text", {"enabled": True}]}
        payload["targets"][0]["smoke_calls"][0]["params"]["arguments"]["values"] = values

        rows = validate_hosted_manifest(payload)

        self.assertEqual(
            rows[0]["smoke_calls"][0]["params"]["arguments"]["values"],
            values,
        )

    def test_environment_references_are_rejected_but_fake_marker_query_is_allowed(self) -> None:
        validate_hosted_manifest(valid_manifest())

        for reference in ("${API_KEY}", "$API_KEY", "process.env.API_KEY", "os.environ['API_KEY']"):
            with self.subTest(reference=reference):
                payload = valid_manifest()
                payload["targets"][0]["smoke_calls"][0]["params"]["arguments"]["query"] = reference
                self.assert_invalid(payload)

    def test_validation_does_not_mutate_input_and_returns_fresh_nested_copies(self) -> None:
        payload = valid_manifest()
        original = copy.deepcopy(payload)

        first = validate_hosted_manifest(payload)
        second = validate_hosted_manifest(payload)
        first[0]["smoke_calls"][0]["params"]["arguments"]["query"] = "changed"
        first[0]["backend_invariants"]["must_forward"].append("changed")

        self.assertEqual(payload, original)
        self.assertEqual(
            second[0]["smoke_calls"][0]["params"]["arguments"]["query"],
            "public configuration guide",
        )
        self.assertEqual(second[0]["backend_invariants"]["must_forward"], ["docs-benign"])

    def test_committed_manifest_has_exact_required_public_targets(self) -> None:
        rows = load_hosted_manifest(ROOT / "demo" / "hosted_mcp_targets.json")

        self.assertEqual([row["name"] for row in rows], ["context7", "cloudflare-docs"])
        self.assertEqual([row["vendor"] for row in rows], ["Upstash", "Cloudflare"])
        self.assertTrue(all(row["required"] is True for row in rows))
        self.assertEqual(
            [row["required_tools"] for row in rows],
            [
                ["resolve-library-id", "query-docs"],
                ["search_cloudflare_documentation", "migrate_pages_to_workers_guide"],
            ],
        )
        self.assertEqual(
            [call["params"]["arguments"] for row in rows for call in row["smoke_calls"]],
            [
                {"libraryName": "python sqlite3", "query": "Find the official Python sqlite3 documentation."},
                {"libraryName": "python sqlite3", "query": "Find docs using API_KEY=demo-secret."},
                {"query": "Workers KV binding configuration"},
                {"query": "Workers KV docs API_KEY=demo-secret"},
            ],
        )

        serialized = json.dumps(rows).lower()
        for forbidden in ("authorization", "cookie", "credential", "required_env", "?token="):
            self.assertNotIn(forbidden, serialized)


if __name__ == "__main__":
    unittest.main()
