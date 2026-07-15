import hashlib
import importlib.metadata
import json
import math
import unittest
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - exercised on Python 3.10
    import tomli as tomllib


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class MCPHTTPDependencyTests(unittest.TestCase):
    def test_httpx_dependency_is_pinned_to_supported_minor_release(self) -> None:
        with (PROJECT_ROOT / "pyproject.toml").open("rb") as handle:
            project = tomllib.load(handle)["project"]

        self.assertIn("httpx>=0.28.1,<0.29", project["dependencies"])
        self.assertTrue(importlib.metadata.version("httpx").startswith("0.28."))


class MCPHTTPTypeTests(unittest.TestCase):
    def _types(self):
        from traceguard import mcp_http_types

        return mcp_http_types

    def test_delivery_and_session_lifecycle_values_are_stable(self) -> None:
        types = self._types()

        self.assertEqual([state.value for state in types.DeliveryState], ["not_sent", "sent", "unknown"])
        self.assertEqual(
            [state.value for state in types.SessionLifecycle],
            ["new", "active", "recovering", "closing", "closed"],
        )

    def test_only_allowlisted_requests_with_ids_are_replay_safe(self) -> None:
        types = self._types()
        safe_methods = {
            "initialize",
            "ping",
            "tools/list",
            "resources/list",
            "resources/read",
            "prompts/list",
            "prompts/get",
            "completion/complete",
        }

        self.assertEqual(types.REPLAY_SAFE_METHODS, frozenset(safe_methods))
        for method in safe_methods:
            with self.subTest(method=method):
                self.assertTrue(types.is_replay_safe({"id": "request-1", "method": method}))
        self.assertFalse(types.is_replay_safe({"id": "call-1", "method": "tools/call"}))
        self.assertFalse(types.is_replay_safe({"method": "ping"}))
        self.assertFalse(types.is_replay_safe({"id": "vendor-1", "method": "vendor/mutate"}))

    def test_replay_requires_a_non_null_scalar_json_rpc_id(self) -> None:
        types = self._types()

        for request_id in ("", "request-1", 0, -3, 1.5):
            with self.subTest(request_id=request_id):
                self.assertTrue(types.is_replay_safe({"id": request_id, "method": "ping"}))
        for request_id in (None, True, False, math.nan, math.inf, -math.inf, [], {}, (1,)):
            with self.subTest(request_id=request_id):
                self.assertFalse(types.is_replay_safe({"id": request_id, "method": "ping"}))

    def test_numeric_request_ids_reject_subclasses_and_values_outside_safe_integer_range(self) -> None:
        types = self._types()
        max_safe_integer = 2**53 - 1

        class MaliciousInt(int):
            def __str__(self) -> str:
                return "Authorization Bearer int-subclass-secret"

            def __format__(self, format_spec: str) -> str:
                return "Authorization Bearer int-subclass-secret"

        class MaliciousFloat(float):
            def __str__(self) -> str:
                return "Authorization Bearer float-subclass-secret"

            def __format__(self, format_spec: str) -> str:
                return "Authorization Bearer float-subclass-secret"

        for request_id in (
            MaliciousInt(7),
            MaliciousFloat(7.0),
            max_safe_integer + 1,
            -(max_safe_integer + 1),
            10**5000,
            -(10**5000),
            float(max_safe_integer + 1),
            -float(max_safe_integer + 1),
        ):
            with self.subTest(request_id_type=type(request_id).__name__):
                self.assertFalse(types.is_replay_safe({"id": request_id, "method": "ping"}))
                error = types.MCPHTTPError(method="ping", request_id=request_id)
                self.assertEqual(error.request_id, "<redacted-invalid-id>")
                for serialized in (str(error), repr(vars(error)), json.dumps(vars(error), default=str)):
                    self.assertNotIn("Authorization", serialized)
                    self.assertNotIn("Bearer", serialized)
                    self.assertNotIn("subclass-secret", serialized)

        for request_id in (
            max_safe_integer,
            -max_safe_integer,
            float(max_safe_integer),
            -float(max_safe_integer),
        ):
            with self.subTest(valid_boundary=request_id):
                self.assertTrue(types.is_replay_safe({"id": request_id, "method": "ping"}))
                error = types.MCPHTTPError(method="ping", request_id=request_id)
                self.assertEqual(error.request_id, request_id)

    def test_safe_endpoint_fingerprint_omits_sensitive_url_components(self) -> None:
        types = self._types()

        fingerprint = types.safe_endpoint_fingerprint(
            "https://alice:pw@example.test:9443/mcp/private?token=secret#fragment"
        )

        self.assertEqual(fingerprint["origin"], "https://example.test")
        self.assertEqual(fingerprint["path_sha256"], hashlib.sha256(b"/mcp/private").hexdigest())
        self.assertEqual(len(fingerprint["path_sha256"]), 64)
        self.assertNotIn("alice", str(fingerprint))
        self.assertNotIn("9443", str(fingerprint))

    def test_endpoint_fingerprint_handles_ipv6_and_invalid_urls_safely(self) -> None:
        types = self._types()

        ipv6 = types.safe_endpoint_fingerprint("https://[2001:db8::1]:9443/mcp?q=secret")
        self.assertEqual(ipv6["origin"], "https://[2001:db8::1]")
        self.assertEqual(ipv6["path_sha256"], hashlib.sha256(b"/mcp").hexdigest())

        invalid_endpoints = (
            "example.test/mcp/missing-scheme-secret",
            "https:///missing-host-secret",
            "ftp://example.test/unsupported-secret",
            "https://example.test:invalid-port-secret/mcp",
            "https://alice\uff1apw@example.test/nfkc-secret",
        )
        empty_path_hash = hashlib.sha256(b"").hexdigest()
        for endpoint in invalid_endpoints:
            with self.subTest(endpoint=endpoint):
                fingerprint = types.safe_endpoint_fingerprint(endpoint)
                serialized = json.dumps(fingerprint)
                self.assertEqual(fingerprint, {"origin": "invalid://endpoint", "path_sha256": empty_path_hash})
                for secret in ("missing", "unsupported", "invalid-port", "alice", "pw", "nfkc"):
                    self.assertNotIn(secret, serialized)

    def test_endpoint_fingerprint_rejects_ipv6_scope_identifiers(self) -> None:
        types = self._types()
        empty_path_hash = hashlib.sha256(b"").hexdigest()
        invalid_fingerprint = {"origin": "invalid://endpoint", "path_sha256": empty_path_hash}

        for scope in ("sk-live-scope", "eth0"):
            with self.subTest(scope=scope):
                fingerprint = types.safe_endpoint_fingerprint(f"https://[fe80::1%25{scope}]/mcp")
                self.assertEqual(fingerprint, invalid_fingerprint)
                for serialized in (str(fingerprint), repr(fingerprint), json.dumps(fingerprint)):
                    self.assertNotIn(scope, serialized)

    def test_ambiguous_tool_call_message_is_safe(self) -> None:
        types = self._types()
        error = types.AmbiguousToolCallError(
            method="tools/call",
            request_id="call-1",
            endpoint="https://alice:pw@example.test:9443/mcp/private?token=secret",
            attempts=1,
            delivery_state=types.DeliveryState.UNKNOWN,
        )

        message = str(error)
        self.assertIn("tools/call", message)
        self.assertIn("call-1", message)
        for secret in ("alice", "pw", "9443", "private", "token", "secret"):
            self.assertNotIn(secret, message)
        self.assertEqual(error.delivery_state, types.DeliveryState.UNKNOWN)
        self.assertEqual(error.attempts, 1)
        self.assertEqual(error.endpoint_fingerprint["origin"], "https://example.test")

    def test_all_error_types_expose_safe_structured_context_without_leaking_payloads(self) -> None:
        types = self._types()
        endpoint = "https://alice:pw@example.test:9443/mcp/private?token=secret#fragment"
        common = {
            "method": "resources/read",
            "request_id": "request-7",
            "endpoint": endpoint,
            "status": 503,
            "attempts": 2,
            "delivery_state": types.DeliveryState.SENT,
            "session_id": "session-sensitive",
            "last_event_id": "event-sensitive",
        }
        errors = [
            types.AdapterRequestError(
                **common,
                cause=RuntimeError("authorization: Bearer bearer-sensitive"),
            ),
            types.BackendClosedError(**common),
            types.MCPHTTPProtocolError(
                **common,
                response_body='{"authorization":"Bearer body-sensitive"}',
                response_headers={
                    "authorization": "Bearer header-sensitive",
                    "cookie": "cookie-sensitive",
                    "mcp-session-id": "header-session-sensitive",
                    "content-type": "application/json; boundary=value-sensitive",
                    "retry-after": "server-sensitive",
                    "x-vendor-secret": "vendor-sensitive",
                },
            ),
            types.EventQueueOverflow(**common, queue_limit=32),
            types.SessionExpiredError(**common),
            types.RetryBudgetExceeded(**common),
            types.AmbiguousToolCallError(**common),
        ]

        for error in errors:
            with self.subTest(error=type(error).__name__):
                self.assertIsInstance(error, types.MCPHTTPError)
                self.assertEqual(error.method, "resources/read")
                self.assertEqual(error.request_id, "request-7")
                self.assertEqual(error.status, 503)
                self.assertEqual(error.attempts, 2)
                self.assertEqual(error.delivery_state, types.DeliveryState.SENT)
                self.assertTrue(error.has_session_id)
                self.assertTrue(error.has_last_event_id)
                self.assertEqual(error.endpoint_fingerprint["origin"], "https://example.test")
                serialized_forms = (
                    str(error),
                    repr(vars(error)),
                    json.dumps(vars(error), default=str),
                )
                for secret in (
                    "alice",
                    "pw",
                    "9443",
                    "private",
                    "token",
                    "secret",
                    "session-sensitive",
                    "event-sensitive",
                    "authorization",
                    "Bearer",
                    "bearer-sensitive",
                    "body-sensitive",
                    "header-sensitive",
                    "cookie-sensitive",
                    "header-session-sensitive",
                    "value-sensitive",
                    "server-sensitive",
                    "vendor-sensitive",
                ):
                    for serialized in serialized_forms:
                        self.assertNotIn(secret, serialized)

        self.assertEqual(errors[0].cause_type, "RuntimeError")
        self.assertTrue(errors[2].has_response_body)
        self.assertTrue(errors[2].has_response_headers)
        self.assertEqual(errors[2].response_header_names, ("content-type", "retry-after"))
        self.assertEqual(errors[3].queue_limit, 32)

    def test_message_fields_and_cause_type_are_safely_normalized(self) -> None:
        types = self._types()
        malicious_cause_type = type("BearerSecretError", (RuntimeError,), {})
        unsafe_method = "tools/call\nAuthorization: Bearer method-secret"
        unsafe_request_id = "request-secret-Bearer"

        error = types.AdapterRequestError(
            method=unsafe_method,
            request_id=unsafe_request_id,
            endpoint="https://example.test/mcp",
            cause=malicious_cause_type("cause-secret"),
        )

        self.assertTrue(error.method.startswith("redacted-sha256:"))
        self.assertTrue(error.request_id.startswith("redacted-sha256:"))
        self.assertTrue(error.cause_type.startswith("RedactedErrorType-sha256:"))
        for serialized in (str(error), repr(vars(error)), json.dumps(vars(error), default=str)):
            for secret in ("Authorization", "Bearer", "method-secret", "request-secret", "cause-secret"):
                self.assertNotIn(secret, serialized)

        long_id = "x" * 1024
        long_error = types.MCPHTTPError(method="ping", request_id=long_id)
        self.assertNotIn(long_id, str(long_error))
        self.assertNotIn(long_id, repr(vars(long_error)))

        with self.assertRaises(TypeError):
            types.AdapterRequestError(cause_type="Bearer attacker-controlled-secret")

    def test_only_controlled_methods_and_narrow_string_ids_are_displayed(self) -> None:
        types = self._types()
        controlled_methods = set(types.REPLAY_SAFE_METHODS) | {
            "tools/call",
            "notifications/initialized",
            "GET",
            "POST",
            "DELETE",
        }
        for method in controlled_methods:
            with self.subTest(method=method):
                error = types.MCPHTTPError(method=method, request_id="call-1")
                self.assertEqual(error.method, method)
                self.assertIn(method, str(error))

        for request_id in ("call-1", "call-9", "request-7"):
            with self.subTest(request_id=request_id):
                error = types.MCPHTTPError(method="ping", request_id=request_id)
                self.assertEqual(error.request_id, request_id)

        bypass_values = (
            ("vendor/read", "call-1"),
            ("ping", "sk-live-123456"),
            ("ping", "eyJhbGciOiJIUzI1NiJ9.payload.signature"),
            ("ping", "PrivateCredentialValue"),
            ("ping", "550e8400-e29b-41d4-a716-446655440000"),
            ("ping", "arbitrary-free-string"),
        )
        for method, request_id in bypass_values:
            with self.subTest(method=method, request_id=request_id):
                error = types.MCPHTTPError(method=method, request_id=request_id)
                serialized_forms = (str(error), repr(vars(error)), json.dumps(vars(error), default=str))
                if method == "vendor/read":
                    self.assertTrue(error.method.startswith("redacted-sha256:"))
                    for serialized in serialized_forms:
                        self.assertNotIn(method, serialized)
                else:
                    self.assertTrue(error.request_id.startswith("redacted-sha256:"))
                    for serialized in serialized_forms:
                        self.assertNotIn(request_id, serialized)

    def test_subclassed_method_and_response_header_strings_are_rejected(self) -> None:
        types = self._types()

        class MaliciousMethod(str):
            def __str__(self) -> str:
                return "Authorization Bearer method-subclass-secret"

            def __format__(self, format_spec: str) -> str:
                return "Authorization Bearer method-subclass-secret"

            def encode(self, encoding: str = "utf-8", errors: str = "strict") -> bytes:
                raise AssertionError("method-subclass-secret encode called")

        method = MaliciousMethod("ping")
        self.assertFalse(types.is_replay_safe({"id": "request-7", "method": method}))
        method_error = types.MCPHTTPError(method=method, request_id="request-7")
        self.assertTrue(method_error.method.startswith("redacted-sha256:"))

        class StatefulHeaderKey(str):
            calls = 0

            def lower(self) -> str:
                type(self).calls += 1
                if type(self).calls == 1:
                    return "content-type"
                return "header-key-subclass-secret"

        class MaliciousHeaderValue(str):
            def __str__(self) -> str:
                return "Authorization Bearer header-value-subclass-secret"

            def __format__(self, format_spec: str) -> str:
                return "Authorization Bearer header-value-subclass-secret"

            def lower(self) -> str:
                return "header-value-subclass-secret"

        header_error = types.MCPHTTPProtocolError(
            method="ping",
            request_id="request-7",
            response_headers={
                StatefulHeaderKey("ignored"): "safe",
                "content-type": MaliciousHeaderValue("application/json"),
                "retry-after": "1",
            },
        )
        self.assertEqual(StatefulHeaderKey.calls, 0)
        self.assertEqual(header_error.response_header_names, ("retry-after",))

        for error in (method_error, header_error):
            for serialized in (str(error), repr(vars(error)), json.dumps(vars(error), default=str)):
                for secret in (
                    "method-subclass-secret",
                    "header-key-subclass-secret",
                    "header-value-subclass-secret",
                    "Authorization",
                    "Bearer",
                ):
                    self.assertNotIn(secret, serialized)

    def test_diagnostic_fields_reject_invalid_types_and_ranges_without_leaking(self) -> None:
        types = self._types()

        class MaliciousValue:
            def __repr__(self) -> str:
                return "diagnostic-object-secret"

            def __str__(self) -> str:
                return "diagnostic-object-secret"

        invalid_fields = (
            {"status": "status-secret"},
            {"status": True},
            {"status": 99},
            {"status": 600},
            {"attempts": "attempts-secret"},
            {"attempts": False},
            {"attempts": -1},
            {"attempts": 1_000_001},
            {"queue_limit": "queue-secret"},
            {"queue_limit": True},
            {"queue_limit": 0},
            {"queue_limit": 1_000_001},
            {"delivery_state": "delivery-secret"},
            {"delivery_state": MaliciousValue()},
            {"status": MaliciousValue()},
        )
        for fields in invalid_fields:
            field_name = next(iter(fields))
            with self.subTest(field=field_name):
                with self.assertRaises(ValueError) as caught:
                    types.MCPHTTPError(method="ping", request_id="request-7", **fields)
                self.assertEqual(str(caught.exception), "invalid MCP HTTP diagnostic field")
                serialized_forms = (
                    str(caught.exception),
                    repr(caught.exception),
                    repr(vars(caught.exception)),
                    json.dumps(vars(caught.exception), default=str),
                )
                for secret in (
                    "status-secret",
                    "attempts-secret",
                    "queue-secret",
                    "delivery-secret",
                    "object-secret",
                ):
                    for serialized in serialized_forms:
                        self.assertNotIn(secret, serialized)

        valid = types.MCPHTTPError(
            method="POST",
            request_id=7,
            status=200,
            attempts=0,
            queue_limit=1,
            delivery_state=types.DeliveryState.NOT_SENT,
        )
        self.assertEqual(valid.status, 200)
        self.assertEqual(valid.attempts, 0)
        self.assertEqual(valid.queue_limit, 1)

    def test_tool_arguments_are_discarded_from_error_state_and_message(self) -> None:
        types = self._types()
        tool_secret = "tool-argument-sensitive"

        error = types.AmbiguousToolCallError(
            method="tools/call",
            request_id="call-9",
            endpoint="https://example.test/mcp",
            delivery_state=types.DeliveryState.UNKNOWN,
            tool_args={"authorization": f"Bearer {tool_secret}"},
        )

        self.assertTrue(error.has_tool_args)
        self.assertNotIn(tool_secret, str(error))
        self.assertNotIn(tool_secret, repr(vars(error)))


if __name__ == "__main__":
    unittest.main()
