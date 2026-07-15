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
