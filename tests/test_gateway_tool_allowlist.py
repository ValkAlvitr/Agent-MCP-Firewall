"""Strict operator MCP tool allowlist: inventory filtering and pre-backend rejection."""

import json
from pathlib import Path
import tempfile
import unittest

from traceguard.mcp_proxy import MCPGuardProxy
from traceguard.mcp_stdio import MCPStdioProxy
from traceguard.runtime import TraceGuardRuntime
from traceguard.store import AuditStore

SUPPORT_MATRIX = json.loads(
    Path("demo/trusted_agent_host/agent-mcp-support.json").read_text(encoding="utf-8"))
ALLOWLIST_PATH = "demo/trusted_agent_host/tool-allowlist.json"
READ_SCHEMA = SUPPORT_MATRIX["tool_details"]["read_text_file"]["input_schema"]
WRITE_SCHEMA = SUPPORT_MATRIX["tool_details"]["write_file"]["input_schema"]
SELECTED = [{"name": "read_text_file", "description": "Read one file",
             "inputSchema": READ_SCHEMA},
            {"name": "write_file", "description": "Write one file",
             "inputSchema": WRITE_SCHEMA}]


class InventoryBackend:
    """Lists the two selected tools plus one extra; counts every request."""

    def __init__(self, tools=None):
        self.tools = tools if tools is not None else SELECTED + [
            {"name": "list_directory", "description": "List a directory",
             "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}},
                             "required": ["path"]}}]
        self.requests = []
        self.closed = False

    def request(self, request):
        self.requests.append(request)
        method = request.get("method")
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": request.get("id"), "result": {"tools": self.tools}}
        if method == "initialize":
            return {"jsonrpc": "2.0", "id": request.get("id"), "result": {
                "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                "serverInfo": {"name": "secure-filesystem-server", "version": "0.2.0"}}}
        return {"jsonrpc": "2.0", "id": request.get("id"),
                "result": {"content": [{"type": "text", "text": "executed"}]}}

    def close(self):
        self.closed = True


def _load():
    from traceguard.tool_allowlist import load_tool_allowlist
    return load_tool_allowlist


class StrictAllowlistTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "README.md").write_text("fixture\n", encoding="utf-8")
        self.store = AuditStore(self.root / "audit.db")
        self.addCleanup(self.store.close)
        self.sid = self.store.create_session(kind="test", name="allowlist")
        self.backend = InventoryBackend()
        self.proxy = self._proxy()

    def _proxy(self, backend=None):
        from traceguard.tracing import TraceRecorder
        allowlist = _load()(ALLOWLIST_PATH)
        return MCPStdioProxy(
            guard=MCPGuardProxy(TraceGuardRuntime(
                workspace_root=self.root, recorder=TraceRecorder(session_id=self.sid))),
            backend=backend or self.backend,
            user_request="Read README.md.",
            audit_store=self.store, session_id=self.sid,
            mcp_server="gateway-backend", tool_allowlist=allowlist,
        )

    def list_request(self):
        return {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}

    def call_request(self, name, arguments=None):
        return {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": name, "arguments": arguments or {}}}

    def test_strict_list_returns_only_selected_tools(self):
        response = self.proxy.handle_request(self.list_request())
        names = [tool["name"] for tool in response["result"]["tools"]]
        self.assertEqual(names, ["read_text_file", "write_file"])
        self.assertEqual(len(self.backend.requests), 1)

    def test_unlisted_direct_call_rejected_before_backend(self):
        before = len(self.backend.requests)
        response = self.proxy.handle_request(self.call_request("list_directory", {"path": "/workspace"}))
        self.assertEqual(response["error"]["data"]["decision"], "block")
        self.assertIn("allowlist", response["error"]["data"]["reason"])
        self.assertEqual(len(self.backend.requests), before)
        # The blocked execution event is recorded server-side on the runtime
        # recorder; the gateway persists the batch per request.
        recorded = [event for event in self.proxy.guard.runtime.recorder.events
                    if event.event_type == "tool_execution_result"
                    and event.payload.get("execution_status") == "blocked"
                    and event.payload.get("tool") == "list_directory"]
        self.assertTrue(recorded)

    def test_missing_selected_tool_fails_closed(self):
        self.proxy = self._proxy(backend=InventoryBackend(
            tools=[SELECTED[1]]))  # read_text_file missing
        with self.assertRaises(ValueError) as ctx:
            self.proxy.handle_request(self.list_request())
        self.assertIn("compatibility_mismatch", str(ctx.exception))

    def test_schema_drift_fails_closed(self):
        drifted = json.loads(json.dumps(SELECTED))
        drifted[0]["inputSchema"]["properties"]["path"]["type"] = "integer"
        self.proxy = self._proxy(backend=InventoryBackend(
            tools=drifted + [InventoryBackend().tools[2]]))
        with self.assertRaises(ValueError) as ctx:
            self.proxy.handle_request(self.list_request())
        self.assertIn("compatibility_mismatch", str(ctx.exception))

    def test_no_allowlist_keeps_default_behavior(self):
        proxy = MCPStdioProxy(
            guard=MCPGuardProxy(TraceGuardRuntime(workspace_root=self.root)),
            backend=self.backend,
            user_request="Read README.md.",
            audit_store=self.store, session_id=self.sid,
            mcp_server="gateway-backend",
        )
        response = proxy.handle_request(self.list_request())
        names = [tool["name"] for tool in response["result"]["tools"]]
        self.assertEqual(names, ["read_text_file", "write_file", "list_directory"])

    def test_allowlist_manifest_matches_support_matrix(self):
        allowlist = _load()(ALLOWLIST_PATH)
        self.assertEqual(allowlist.mcp_server, "gateway-backend")
        for name in ("read_text_file", "write_file"):
            tool = allowlist.get(name)
            matrix = SUPPORT_MATRIX["tool_details"][name]
            self.assertEqual(tool.input_schema_sha256, matrix["input_schema_sha256"])


class GatewayIntegrationTests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import threading
        from http.server import ThreadingHTTPServer
        from urllib.request import Request, urlopen
        from urllib.error import HTTPError
        from traceguard.gateway_http import build_gateway_handler
        self._urlopen, self._Request, self._HTTPError = urlopen, Request, HTTPError
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "README.md").write_text("fixture\n", encoding="utf-8")
        self.token = "g" * 48
        credentials = self.root / "clients.json"
        credentials.write_text(json.dumps({"clients": [{
            "client_id": "agent", "token_sha256": hashlib.sha256(self.token.encode()).hexdigest(),
            "user_request": "Read README.md.", "workspace_root": str(self.root)}]}))
        credentials.chmod(0o600)
        self.backend = InventoryBackend()
        self.handler = build_gateway_handler(
            endpoint="http://backend.invalid/mcp", policy_path="policies/default.yaml",
            backend_factory=lambda *a, **k: self.backend,
            credentials_path=str(credentials),
            audit_session=lambda: (AuditStore(self.root / "audit.db"), None, True),
            max_sessions=2, tool_allowlist=_load()(ALLOWLIST_PATH),
        )
        server = ThreadingHTTPServer(("127.0.0.1", 0), self.handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close(), thread.join(timeout=5)))
        self.base = f"http://127.0.0.1:{server.server_address[1]}"

    def request(self, method, *, sid=None, params=None):
        headers = {"Content-Type": "application/json", "Authorization": "Bearer " + self.token}
        if sid:
            headers["Mcp-Session-Id"] = sid
        data = json.dumps({"jsonrpc": "2.0", "id": 3, "method": method,
                           "params": params or {}}).encode()
        request = self._Request(self.base + "/mcp", data=data, headers=headers, method="POST")
        try:
            response = self._urlopen(request, timeout=5)
        except self._HTTPError as error:
            response = error
        with response:
            body = response.read()
            return response.status, dict(response.headers), json.loads(body) if body else {}

    def test_gateway_hides_and_rejects_unlisted_tools(self):
        _, headers, _ = self.request("initialize")
        sid = headers["Mcp-Session-Id"]
        _, _, listing = self.request("tools/list", sid=sid)
        names = [tool["name"] for tool in listing["result"]["tools"]]
        self.assertEqual(names, ["read_text_file", "write_file"])
        before = len(self.backend.requests)
        status, _, blocked = self.request(
            "tools/call", sid=sid, params={"name": "list_directory", "arguments": {"path": "/workspace"}})
        self.assertEqual(status, 200)
        self.assertEqual(blocked["error"]["data"]["decision"], "block")
        self.assertEqual(len(self.backend.requests), before)
        store = AuditStore(self.root / "audit.db")
        try:
            rows = store.conn.execute(
                "select payload_json from trace_events where event_type = ?",
                ("gateway_request_context",)).fetchall()
            self.assertEqual(len(rows), 1)
            context = json.loads(rows[0][0])
            self.assertEqual(context["execution_status"], "blocked")
            self.assertEqual(context["decision"], "block")
            self.assertEqual(context["decision_code"], 1)
            self.assertEqual(context["enforcement_action"], "block")
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
