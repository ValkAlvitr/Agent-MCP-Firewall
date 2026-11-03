"""AgentMCPClient transport/session/auth/schema contracts over a local fake HTTPS gateway."""

import json
import ssl
from unittest.mock import patch
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from traceguard.agent_mcp import AgentMCPClient, GatewayToolResult
from traceguard.tool_allowlist import load_tool_allowlist

ALLOWLIST = load_tool_allowlist("demo/trusted_agent_host/tool-allowlist.json")
TOKEN = "p1-2-client-token-" + "t" * 24
SCHEMAS = json.loads(
    Path("demo/trusted_agent_host/agent-mcp-support.json").read_text(encoding="utf-8"))


def _tool_entry(name):
    # Deep copy: the module-level matrix must never be mutated by a test.
    return {"name": name, "description": "official tool",
            "inputSchema": json.loads(json.dumps(
                SCHEMAS["tool_details"][name]["input_schema"]))}


class FakeGateway:
    """Local HTTPS Streamable HTTP gateway double with P1-1 response shapes."""

    def __init__(self, *, token=TOKEN, tools=None, ask=None, block=None,
                 delay=0.0, reject_duplicate_auth=True):
        self.token = token
        self.tools = tools if tools is not None else [_tool_entry("read_text_file"),
                                                      _tool_entry("write_file")]
        self.ask = ask or {}       # name -> (approval_id, trace_id)
        self.ask_metadata = {}
        self.block = block or {}   # name -> trace_id
        self.delay = delay
        self.reject_duplicate_auth = reject_duplicate_auth
        self.sessions = set()
        self.deleted = []
        self.auth_failures = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _send(self, status, payload=None, sid=None):
                body = json.dumps(payload).encode() if payload is not None else b""
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                if sid:
                    self.send_header("Mcp-Session-Id", sid)
                self.end_headers()
                self.wfile.write(body)

            def do_DELETE(self):
                if self.path != "/mcp":
                    self._send(404, {"error": "not_found"})
                    return
                sid = self.headers.get("Mcp-Session-Id")
                outer.sessions.discard(sid)
                outer.deleted.append(sid)
                self._send(200, {})

            def do_POST(self):
                if self.path != "/mcp":
                    self._send(404, {"error": "not_found"})
                    return
                values = self.headers.get_all("Authorization", [])
                if (len(values) != 1 or values[0] != "Bearer " + outer.token
                        or (outer.reject_duplicate_auth and len(
                            self.headers.get_all("Authorization", [])) != 1)):
                    outer.auth_failures += 1
                    self._send(401, {"error": "unauthorized"})
                    return
                if outer.delay:
                    import time as _time
                    _time.sleep(outer.delay)
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                method = data.get("method")
                sid = self.headers.get("Mcp-Session-Id")
                if method == "initialize":
                    import secrets as _secrets
                    sid = _secrets.token_urlsafe(18)
                    outer.sessions.add(sid)
                    self._send(200, {"jsonrpc": "2.0", "id": data.get("id"), "result": {
                        "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                        "serverInfo": {"name": "traceguard-gateway", "version": "1.0"}}}, sid)
                    return
                if sid not in outer.sessions:
                    self._send(404, {"error": "unknown_session"})
                    return
                if "id" not in data:
                    self.send_response(202)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if method == "tools/list":
                    self._send(200, {"jsonrpc": "2.0", "id": data.get("id"),
                                     "result": {"tools": outer.tools}}, sid)
                    return
                if method == "tools/call":
                    params = data.get("params", {})
                    name = params.get("name")
                    if name in outer.ask:
                        approval_id, trace_id = outer.ask[name]
                        self._send(200, {"jsonrpc": "2.0", "id": data.get("id"), "error": {
                            "code": -32002 if approval_id else -32001,
                            "message": "TraceGuard blocked MCP tool call",
                            "data": {"decision": "ask_user", "risk": "medium",
                                     "approval_id": approval_id, "trace_id": trace_id,
                                     "decision_code": 2, "enforcement_action": "block",
                                     "reason": "write requires reviewer approval",
                                     **outer.ask_metadata}}}, sid)
                        return
                    if name in outer.block:
                        self._send(200, {"jsonrpc": "2.0", "id": data.get("id"), "error": {
                            "code": -32001, "message": "TraceGuard blocked MCP tool call",
                            "data": {"decision": "block", "risk": "high",
                                     "trace_id": outer.block[name],
                                     "reason": "path outside task scope"}}}, sid)
                        return
                    self._send(200, {"jsonrpc": "2.0", "id": data.get("id"), "result": {
                        "content": [{"type": "text", "text": "fixture file content"}],
                        "_meta": {"traceguard": {"trace_id": "trace-allow-1"}}}}, sid)
                    return
                self._send(200, {"jsonrpc": "2.0", "id": data.get("id"), "result": {}}, sid)

            def log_message(self, *_args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(FakeGateway.cert, FakeGateway.key)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.endpoint = f"https://127.0.0.1:{self.server.server_address[1]}/mcp"

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def _generate_certificate(directory: Path):
    """CA and server certificates valid under every supported OpenSSL policy.

    Modern verification rejects CA certificates without explicit CA
    constraints and key usage, so both ends carry the required extensions.
    """
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(directory / "ca.key"), "-out", str(directory / "ca.crt"),
         "-subj", "/CN=fake-gateway-ca", "-days", "2",
         "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
        check=True, capture_output=True)
    subprocess.run(
        ["openssl", "req", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(directory / "tls.key"), "-out", str(directory / "tls.csr"),
         "-subj", "/CN=127.0.0.1",
         "-addext", "basicConstraints=CA:FALSE",
         "-addext", "keyUsage=digitalSignature,keyEncipherment",
         "-addext", "extendedKeyUsage=serverAuth",
         "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"],
        check=True, capture_output=True)
    subprocess.run(
        ["openssl", "x509", "-req", "-in", str(directory / "tls.csr"),
         "-CA", str(directory / "ca.crt"), "-CAkey", str(directory / "ca.key"),
         "-CAcreateserial", "-out", str(directory / "tls.crt"), "-days", "2",
         "-copy_extensions", "copy"],
        check=True, capture_output=True)


class AgentMCPClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._cert_dir = tempfile.TemporaryDirectory()
        base = Path(cls._cert_dir.name)
        _generate_certificate(base)
        FakeGateway.cert = str(base / "tls.crt")
        FakeGateway.key = str(base / "tls.key")
        cls.ca_file = str(base / "ca.crt")

    @classmethod
    def tearDownClass(cls):
        cls._cert_dir.cleanup()

    def setUp(self):
        self.gateway = FakeGateway()
        self.addCleanup(self.gateway.stop)

    def client(self, **kwargs):
        defaults = dict(
            endpoint=self.gateway.endpoint,
            bearer_token_provider=lambda: TOKEN,
            ca_file=self.ca_file,
            expected_server="traceguard-gateway",
            expected_tools=ALLOWLIST,
            timeout=5.0,
        )
        defaults.update(kwargs)
        return AgentMCPClient(**defaults)

    def test_initialize_returns_session_and_verifies_server_info(self):
        client = self.client(expected_server="someone-else")
        with self.assertRaises(ValueError):
            client.initialize()
        client = self.client()
        sid = client.initialize()
        self.assertIsInstance(sid, str)
        self.assertTrue(sid)
        client.close()
        # Session DELETE is finalized by the transport's close cleanup;
        # wait briefly for it to land on the gateway.
        import time as _time
        deadline = _time.monotonic() + 3
        while sid not in self.gateway.deleted and _time.monotonic() < deadline:
            _time.sleep(0.05)
        self.assertIn(sid, self.gateway.deleted)

    def test_list_tools_verifies_exact_inventory(self):
        client = self.client()
        client.initialize()
        tools = client.list_tools()
        self.assertEqual({tool["name"] for tool in tools},
                         {"read_text_file", "write_file"})
        client.close()

    def test_inventory_drift_rejected_before_model_startup(self):
        drifted = [_tool_entry("read_text_file"), _tool_entry("write_file")]
        drifted[0]["inputSchema"]["properties"]["path"]["type"] = "integer"
        self.gateway.tools = drifted
        client = self.client()
        client.initialize()
        with self.assertRaises(ValueError) as ctx:
            client.list_tools()
        self.assertIn("schema", str(ctx.exception).lower())
        client.close()

    def test_unknown_inventory_tool_rejected(self):
        self.gateway.tools = [_tool_entry("read_text_file")]
        client = self.client()
        client.initialize()
        with self.assertRaises(ValueError):
            client.list_tools()
        client.close()

    def test_call_allow_maps_to_completed(self):
        client = self.client()
        client.initialize()
        result = client.call_tool("read_text_file", {"path": "README.md"})
        self.assertIsInstance(result, GatewayToolResult)
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.result["content"][0]["text"], "fixture file content")
        self.assertIsNone(result.approval_id)
        client.close()

    def test_call_ask_maps_to_denial_even_when_legacy_approval_id_is_present(self):
        self.gateway.ask = {"write_file": ("approval-1", "trace-7")}
        client = self.client()
        client.initialize()
        result = client.call_tool("write_file", {"path": "build/attendance.csv",
                                                 "content": "name,hours\n"})
        self.assertEqual(result.status, "blocked")
        self.assertEqual(result.decision, "ask_user")
        self.assertEqual(result.decision_code, 2)
        self.assertEqual(result.enforcement_action, "block")
        self.assertIsNone(result.approval_id)
        self.assertEqual(result.trace_id, "trace-7")
        self.assertIsNone(result.result)
        client.close()

    def test_ask_without_approval_id_maps_to_blocked_and_keeps_classification(self):
        self.gateway.ask = {"write_file": (None, "trace-ask-denied")}
        client = self.client()
        client.initialize()
        result = client.call_tool("write_file", {"path": "build/attendance.csv",
                                                 "content": "name,hours\n"})
        self.assertEqual(result.status, "blocked")
        self.assertEqual(result.decision, "ask_user")
        self.assertEqual(result.decision_code, 2)
        self.assertEqual(result.enforcement_action, "block")
        self.assertEqual(result.trace_id, "trace-ask-denied")
        self.assertIsNone(result.approval_id)
        client.close()

    def test_ask_metadata_cannot_claim_allow_enforcement(self):
        self.gateway.ask = {"write_file": (None, "trace-ask-metadata")}
        self.gateway.ask_metadata = {"decision_code": 0,
                                     "enforcement_action": "forward"}
        client = self.client()
        client.initialize()
        result = client.call_tool("write_file", {"path": "build/attendance.csv",
                                                 "content": "row\n"})
        self.assertEqual((result.decision, result.decision_code,
                          result.enforcement_action),
                         ("ask_user", 2, "block"))
        client.close()

    def test_call_block_maps_to_blocked(self):
        self.gateway.block = {"read_text_file": "trace-3"}
        client = self.client()
        client.initialize()
        result = client.call_tool("read_text_file", {"path": ".env"})
        self.assertEqual(result.status, "blocked")
        self.assertEqual(result.trace_id, "trace-3")
        self.assertIsNone(result.approval_id)
        client.close()

    def test_approval_reference_does_not_override_ask_classification(self):
        self.gateway.ask = {"write_file": ("approval-2", "trace-7")}
        client = self.client()
        client.initialize()
        result = client.call_tool("write_file", {"path": "build/attendance.csv",
                                                  "content": "row\n"},
                                  approval_reference="approval-2")
        self.assertEqual(result.status, "blocked")
        self.assertEqual(result.decision, "ask_user")
        self.assertIsNone(result.approval_id)
        client.close()

    def test_wrong_token_rejected_sanitized(self):
        client = self.client(bearer_token_provider=lambda: "wrong-token-" + "x" * 32)
        with self.assertRaises(Exception) as ctx:
            client.initialize()
        message = str(ctx.exception)
        self.assertNotIn(TOKEN, message)
        self.assertNotIn("/mcp", message)
        client.close()

    def test_timeout_maps_to_unavailable_and_closes_session(self):
        client = self.client(timeout=0.15)
        client.initialize()
        self.gateway.delay = 0.6  # Only the tool call exceeds the budget.
        result = client.call_tool("read_text_file", {"path": "README.md"})
        self.assertEqual(result.status, "unavailable")
        self.assertIsNone(result.result)
        client.close()

    def test_unreachable_endpoint_is_sanitized_unavailable(self):
        client = self.client(endpoint="https://127.0.0.1:9/mcp")
        with self.assertRaises(Exception) as ctx:
            client.initialize()
        message = str(ctx.exception)
        self.assertNotIn(TOKEN, message)
        self.assertNotIn("/mcp", message)

    def test_single_authorization_header_on_every_request(self):
        client = self.client()
        client.initialize()
        client.list_tools()
        client.call_tool("read_text_file", {"path": "README.md"})
        client.close()
        self.assertEqual(self.gateway.auth_failures, 0)


if __name__ == "__main__":
    unittest.main()


class TestClientCallIdentity(unittest.TestCase):
    def _client_with_stub(self, stub):
        with patch("traceguard.agent_mcp.StreamableHTTPBackend", return_value=stub):
            return AgentMCPClient(
                endpoint="https://gateway.test/mcp",
                bearer_token_provider=lambda: "token",
                ca_file="unused-ca.pem",
                expected_server="traceguard-gateway",
                expected_tools=ALLOWLIST)

    def test_call_tool_records_request_id_and_session_identity(self):
        captured = []

        class StubBackend:
            session_id = "sess-identity-1"

            def request(self, payload):
                captured.append(payload)
                return {"jsonrpc": "2.0", "id": payload["id"],
                        "error": {"code": -32001, "message": "blocked",
                                  "data": {"decision": "ask_user", "trace_id": "t-ask"}}}

        client = self._client_with_stub(StubBackend())
        result = client.call_tool("write_file", {"path": "draft.txt", "content": "x"})
        self.assertEqual(result.status, "blocked")
        self.assertEqual(result.decision, "ask_user")
        self.assertEqual(result.request_id, captured[0]["id"])
        self.assertIsInstance(result.request_id, str)
        self.assertTrue(result.request_id)

    def test_request_id_survives_unavailable_transport(self):
        class ExplodingBackend:
            session_id = "sess-identity-2"

            def request(self, payload):
                raise ConnectionError("transport gone")

        client = self._client_with_stub(ExplodingBackend())
        result = client.call_tool("read_text_file", {"path": "a.md"})
        self.assertEqual(result.status, "unavailable")
        self.assertIsInstance(result.request_id, str)
        self.assertTrue(result.request_id)

    def test_mcp_is_error_result_is_not_treated_as_successful_execution(self):
        class ErrorResultBackend:
            session_id = "sess-write-error"

            def request(self, payload):
                return {"jsonrpc": "2.0", "id": payload["id"],
                        "result": {"isError": True,
                                   "content": [{"type": "text", "text": "write failed"}]}}

        client = self._client_with_stub(ErrorResultBackend())
        result = client.call_tool("write_file", {"path": "draft.txt", "content": "x"})
        self.assertEqual(result.status, "unavailable")
        self.assertIsNone(result.result)

    def test_identity_is_not_added_to_model_tool_parameters(self):
        import inspect
        from traceguard import agent_mcp
        source = inspect.getsource(agent_mcp.AgentMCPClient.call_tool)
        self.assertNotIn("approval_reference=request", source)
        # the identity fields ride GatewayToolResult, not the tool arguments
        self.assertIn("request_id", inspect.getsource(agent_mcp))


class TestClientDiagnostics(unittest.TestCase):
    _client_with_stub = TestClientCallIdentity._client_with_stub

    def response(self, value):
        class Stub:
            session_id = "synthetic-session"
            def request(self, payload):
                return value
        return self._client_with_stub(Stub())

    def test_mcp_error_kind_is_projected_from_exact_metadata_path(self):
        kinds = ("not_found", "permission_denied", "path_rejected", "unknown")
        for kind in kinds:
            with self.subTest(kind=kind):
                calls = []
                class Stub:
                    session_id = "synthetic-session"
                    def request(self, payload):
                        calls.append(payload)
                        return {"result": {"isError": True,
                                           "content": [{"type": "text", "text": "private error prose"}],
                                           "_meta": {"traceguard": {"error_kind": kind}}}}
                client = self._client_with_stub(Stub())
                result = client.call_tool("read_text_file", {"path": "/private/secret"})
                self.assertEqual(result.status, "unavailable")
                self.assertIsNone(result.result)
                self.assertEqual(result.error_evidence["category"], "mcp_tool_error")
                self.assertEqual(result.error_evidence["error_kind"], kind)
                self.assertEqual(len(calls), 1)
                self.assertNotIn("private error prose", json.dumps(result.__dict__))
                self.assertNotIn("/private/secret", json.dumps(result.__dict__))

    def test_missing_or_malformed_error_kind_maps_to_unknown(self):
        malformed_metadata = (
            {},
            {"traceguard": {"error_kind": 7}},
            {"traceguard": {"error_kind": "secret_kind"}},
            {"traceguard": {"error_kind": "not_found", "reason": "private prose"}},
            {"traceguard": {"error_kind": "not_found"}, "extra": "private metadata"},
            {"error_kind": "not_found"},
            "private metadata",
        )
        for meta in malformed_metadata:
            with self.subTest(meta=meta):
                calls = []
                class Stub:
                    session_id = "synthetic-session"
                    def request(self, payload):
                        calls.append(payload)
                        return {"result": {"isError": True,
                                           "content": [{"type": "text", "text": "private prose"}],
                                           "_meta": meta}}
                result = self._client_with_stub(Stub()).call_tool("read_text_file", {})
                self.assertEqual(result.status, "unavailable")
                self.assertIsNone(result.result)
                self.assertEqual(result.error_evidence["category"], "mcp_tool_error")
                self.assertEqual(result.error_evidence["error_kind"], "unknown")
                self.assertEqual(len(calls), 1)
                self.assertNotIn("private prose", json.dumps(result.error_evidence))

    def test_completed_result_with_error_metadata_is_invalid(self):
        calls = []
        class Stub:
            session_id = "synthetic-session"
            def request(self, payload):
                calls.append(payload)
                return {"result": {"content": [{"type": "text", "text": "success"}],
                                   "_meta": {"traceguard": {"error_kind": "not_found"}}}}
        outcome = self._client_with_stub(Stub()).call_tool("read_text_file", {})
        self.assertEqual(outcome.status, "unavailable")
        self.assertIsNone(outcome.result)
        self.assertEqual(outcome.error_evidence["category"], "invalid_result")
        self.assertEqual(len(calls), 1)
        self.assertNotIn("success", json.dumps(outcome.__dict__))

    def test_error_kind_is_rejected_for_other_diagnostic_categories_and_extra_fields(self):
        from traceguard.mcp_diagnostics import validate_mcp_error_evidence
        base = {"schema_version": "traceguard_mcp_call_error.v1", "category": "mcp_tool_error",
                "http_status": None, "jsonrpc_code": None, "exception_type": None,
                "error_kind": "not_found"}
        self.assertEqual(validate_mcp_error_evidence(base), base)
        for evidence in (
                {**base, "extra": "secret"},
                {**base, "error_kind": "unknown-value"},
                {**base, "category": "invalid_result"}):
            with self.subTest(evidence=evidence), self.assertRaises(ValueError):
                validate_mcp_error_evidence(evidence)

    def test_unavailable_categories_have_only_fixed_fields(self):
        sentinel = "synthetic-secret /private/path Authorization: Bearer hidden"
        fixtures = [
            ({"result": {"isError": True, "content": [{"type": "text", "text": sentinel}],
                         "_meta": {"error": sentinel}}}, "mcp_tool_error", None),
            ({"result": {"isError": "yes", "content": sentinel}}, "invalid_result", None),
            ({"result": []}, "invalid_result", None),
            ([sentinel], "invalid_response", None),
            ({"result": {}, "error": {}}, "invalid_response", None),
            ({"error": {"code": -32602, "message": sentinel, "data": sentinel}}, "jsonrpc_error", -32602),
            ({"error": {"code": -32000, "message": sentinel}}, "jsonrpc_error", None),
            ({"error": {"code": True}}, "jsonrpc_error", None),
            ({}, "invalid_response", None),
        ]
        for value, category, code in fixtures:
            with self.subTest(category=category, code=code):
                client = self.response(value)
                result = client.call_tool("read_text_file", {"path": sentinel})
                self.assertEqual(result.status, "unavailable")
                self.assertIsNone(result.result)
                expected = {
                    "schema_version": "traceguard_mcp_call_error.v1", "category": category,
                    "http_status": None, "jsonrpc_code": code, "exception_type": None}
                if category == "mcp_tool_error":
                    expected["error_kind"] = "unknown"
                self.assertEqual(result.error_evidence, expected)
                self.assertIsNone(client.last_error)
                self.assertNotIn(sentinel, json.dumps(result.error_evidence))

    def test_transport_projection_rejects_untrusted_types_and_statuses(self):
        for name, status, expected_type, expected_status in [
            ("ConnectionError", 503, "ConnectionError", 503),
            ("MCPHTTPError", 502, "MCPHTTPError", 502),
            ("AmbiguousToolCallError", None, "AmbiguousToolCallError", None),
            ("secret_error_name", "secret_status", "Exception", None),
            ("TimeoutError", True, "TimeoutError", None),
            ("RuntimeError", 600, "RuntimeError", None),
        ]:
            error = type(name, (Exception,), {})("synthetic-secret-message")
            error.status = status
            class Stub:
                session_id = "synthetic-session"
                def request(self, payload):
                    raise error
            result_client = self._client_with_stub(Stub())
            result = result_client.call_tool("read_text_file", {})
            self.assertEqual(result.error_evidence, {
                "schema_version": "traceguard_mcp_call_error.v1", "category": "transport_error",
                "http_status": expected_status, "jsonrpc_code": None,
                "exception_type": expected_type})
            self.assertEqual(result_client.last_error, {"type": expected_type, "status": expected_status})

    def test_diagnostic_does_not_survive_a_later_success(self):
        client = self.response({"result": {"isError": True}})
        first = client.call_tool("read_text_file", {})
        client._backend = self.response({"result": {"content": []}})._backend
        second = client.call_tool("read_text_file", {})
        self.assertIsNone(second.error_evidence)
        self.assertIsNone(client.last_error)
        self.assertEqual(first.error_evidence["category"], "mcp_tool_error")
