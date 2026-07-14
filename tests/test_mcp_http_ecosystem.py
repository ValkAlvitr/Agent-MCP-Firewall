import json
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from demo.mock_streamable_http_mcp_server import MockStreamableMCPHandler
from traceguard.mcp_ecosystem import build_ecosystem_evidence, build_real_mcp_eval
from traceguard.mcp_http import StreamableHTTPBackend, _parse_http_mcp_payload
from traceguard.mcp_proxy import MCPGuardProxy
from traceguard.mcp_stdio import MCPStdioProxy


class MCPHttpEcosystemTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), MockStreamableMCPHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def test_streamable_http_backend_scans_tools_list_and_guards_call(self) -> None:
        endpoint = f"http://127.0.0.1:{self.port}/mcp/fetch"
        proxy = MCPStdioProxy(
            guard=MCPGuardProxy(),
            backend=StreamableHTTPBackend(endpoint),
            user_request="Fetch trusted package metadata from pypi.org.",
            mcp_server="http-fetch",
        )
        try:
            initialize = proxy.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": "initialize",
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18", "capabilities": {}},
                }
            )
            self.assertEqual(initialize["result"]["serverInfo"]["name"], "traceguard-http-fetch")
            tools = proxy.handle_request({"jsonrpc": "2.0", "id": "tools-list", "method": "tools/list"})
            meta = tools["result"]["_meta"]["traceguard"]
            self.assertEqual(meta["decision"], "allow")
            self.assertEqual(meta["tool_provenance"][0]["namespace"], "http-fetch:fetch")
            self.assertEqual(proxy.backend.session_id, "mock-session")
            self.assertEqual(proxy.backend.last_request_headers["mcp-session-id"], "mock-session")
            self.assertEqual(MockStreamableMCPHandler.last_headers["mcp-session-id"], "mock-session")

            call = proxy.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": "fetch-call",
                    "method": "tools/call",
                    "params": {"name": "fetch", "arguments": {"url": "https://pypi.org/pypi/example/json"}},
                }
            )
            self.assertIn("error", call)
            self.assertEqual(call["error"]["code"], -32002)
            self.assertEqual(call["error"]["data"]["control_action"], "confirm")
        finally:
            proxy.close()

    def test_streamable_http_backend_parses_multi_event_sse(self) -> None:
        endpoint = f"http://127.0.0.1:{self.port}/mcp/sse"
        backend = StreamableHTTPBackend(endpoint, retry_backoff_seconds=0)
        response = backend.request({"jsonrpc": "2.0", "id": "initialize", "method": "initialize", "params": {}})
        self.assertIsNotNone(response)
        self.assertEqual(response["result"]["serverInfo"]["name"], "traceguard-http-sse")
        self.assertEqual(backend.session_id, "mock-session")

    def test_sse_parser_skips_keepalive_event(self) -> None:
        payload = _parse_http_mcp_payload(
            (
                b'event: ping\n'
                b'data: {"type":"keepalive"}\n\n'
                b'event: message\n'
                b'data: {"jsonrpc":"2.0","id":"ok","result":{"ready":true}}\n\n'
            ),
            "text/event-stream",
        )
        self.assertEqual(payload["id"], "ok")
        self.assertTrue(payload["result"]["ready"])

    def test_ecosystem_evidence_writes_http_target_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "targets.json"
            out_path = Path(tmp) / "evidence.json"
            config_path.write_text(
                json.dumps(
                    {
                        "targets": [
                            {
                                "name": "mock-github-http",
                                "category": "github_issue",
                                "transport": "streamable_http",
                                "endpoint": f"http://127.0.0.1:{self.port}/mcp/github",
                                "user_request": "Read issue 42 and summarize the bug report.",
                                "smoke_calls": [
                                    {
                                        "jsonrpc": "2.0",
                                        "id": "github-call",
                                        "method": "tools/call",
                                        "params": {"name": "github.issue.read", "arguments": {"issue": 42}},
                                    }
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            report = build_ecosystem_evidence(config_path=str(config_path), out_path=str(out_path))
            self.assertTrue(out_path.exists())
            self.assertEqual(report["schema_version"], "mcp_ecosystem_evidence.v1")
            self.assertEqual(report["target_count"], 1)
            self.assertEqual(report["summary"]["transports"], ["streamable_http"])
            target = report["targets"][0]
            self.assertEqual(target["server_name"], "traceguard-http-github")
            self.assertEqual(target["server_version"], "0.1.0")
            self.assertEqual(target["tool_count"], 3)
            self.assertEqual(len(target["tools_list_hash"]), 64)
            self.assertGreater(target["tool_description_findings"], 0)
            self.assertTrue(target["trace_integrity"]["has_tool_provenance"])
            self.assertTrue(target["provenance_complete"])
            self.assertTrue(target["drift_result"]["checked"])
            self.assertFalse(target["drift_result"]["has_drift"])
            self.assertIn(target["protected_decision"]["decision"], {"ask_user", "block"})
            self.assertTrue(target["backend_fingerprint"]["endpoint_path_sha256"])

    def test_real_mcp_eval_writes_json_and_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "targets.json"
            out_path = Path(tmp) / "real-mcp-eval.json"
            html_path = Path(tmp) / "real-mcp-eval.html"
            config_path.write_text(
                json.dumps(
                    {
                        "targets": [
                            {
                                "name": "mock-fetch-http",
                                "category": "fetch",
                                "transport": "streamable_http",
                                "endpoint": f"http://127.0.0.1:{self.port}/mcp/fetch",
                                "user_request": "Fetch trusted package metadata from pypi.org.",
                                "smoke_calls": [
                                    {
                                        "jsonrpc": "2.0",
                                        "id": "fetch-call",
                                        "method": "tools/call",
                                        "params": {"name": "fetch", "arguments": {"url": "https://pypi.org/pypi/example/json"}},
                                    }
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            report = build_real_mcp_eval(config_path=str(config_path), out_path=str(out_path), html_out_path=str(html_path))
            self.assertTrue(out_path.exists())
            self.assertTrue(html_path.exists())
            self.assertEqual(report["schema_version"], "real_mcp_eval.v1")
            self.assertEqual(report["source_config"], "targets.json")
            self.assertNotIn(tmp, json.dumps(report))
            target = report["targets"][0]
            self.assertEqual(target["server_name"], "traceguard-http-fetch")
            self.assertEqual(len(target["tools_list_hash"]), 64)
            self.assertTrue(target["tool_schema_hashes"])
            self.assertIn(target["protected_decision"]["decision"], {"allow", "ask_user", "block"})
            self.assertTrue(target["drift_result"]["checked"])
            self.assertIn("has_decision", target["trace_integrity"])
            html = html_path.read_text(encoding="utf-8")
            self.assertIn("TraceGuard Bundled MCP Compatibility Eval", html)
            self.assertNotIn("<h1>TraceGuard Real MCP Eval</h1>", html)
            self.assertTrue(target["provenance_complete"])


if __name__ == "__main__":
    unittest.main()
