from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class AuthenticatedMockMCPServer:
    """Deterministic in-memory Streamable HTTP MCP fixture for local evidence."""

    def __init__(
        self,
        *,
        token: str,
        stateful: bool,
        server_name: str = "TraceGuard Mock MCP",
        recover_once: bool = False,
        sse_get: bool = False,
    ) -> None:
        self._token = token
        self.stateful = stateful
        self.server_name = server_name
        self.recover_once = recover_once
        self.sse_get = sse_get
        self._expired = False
        self._initialize_count = 0
        self._get_count = 0
        self.records: list[dict[str, Any]] = []
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="traceguard-authenticated-mock",
            daemon=True,
        )

    @property
    def endpoint(self) -> str:
        host, port = self._httpd.server_address
        return f"http://{host}:{port}/mcp"

    @property
    def auth_failures(self) -> int:
        return sum(record["status"] == 401 for record in self.records)

    def __enter__(self) -> "AuthenticatedMockMCPServer":
        self._thread.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2)
        if self._thread.is_alive():
            raise AssertionError("authenticated mock server did not stop")

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, _format: str, *_args: object) -> None:
                return

            def _record(self, method: str, status: int) -> None:
                owner.records.append(
                    {
                        "method": method,
                        "status": status,
                        "auth_present": self.headers.get("Authorization") == f"Bearer {owner._token}",
                        "session_header_present": bool(self.headers.get("Mcp-Session-Id")),
                        "resume_header_present": bool(self.headers.get("Last-Event-ID")),
                    }
                )

            def _send(self, status: int, payload: bytes = b"", *, content_type: str = "application/json") -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                if owner.stateful:
                    self.send_header("Mcp-Session-Id", "mock-session")
                self.end_headers()
                if payload:
                    self.wfile.write(payload)

            def _authorized(self, method: str) -> bool:
                if self.headers.get("Authorization") != f"Bearer {owner._token}":
                    self._record(method, 401)
                    self._send(401)
                    return False
                return True

            def do_POST(self) -> None:
                if not self._authorized("POST"):
                    return
                try:
                    request = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
                except (ValueError, TypeError):
                    self._record("POST", 400)
                    self._send(400)
                    return
                method = request.get("method")
                if method == "initialize":
                    owner._initialize_count += 1
                    result = {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": owner.server_name, "version": "local"},
                    }
                    body = {"jsonrpc": "2.0", "id": request.get("id"), "result": result}
                    payload = json.dumps(body).encode()
                    if not owner.stateful:
                        payload = b"event: message\nid: mock-event\ndata: " + payload + b"\n\n"
                        self._record("POST", 200)
                        self._send(200, payload, content_type="text/event-stream")
                    else:
                        self._record("POST", 200)
                        self._send(200, payload)
                    return
                if method == "notifications/initialized":
                    self._record("POST", 202)
                    self._send(202)
                    return
                if method == "tools/list":
                    if owner.recover_once and not owner._expired:
                        owner._expired = True
                        self._record("POST", 410)
                        self._send(410)
                        return
                    result = {
                        "tools": [
                            {
                                "name": "search_cloudflare_documentation",
                                "description": "Search public documentation.",
                                "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}},
                            }
                        ]
                    }
                    body = {"jsonrpc": "2.0", "id": request.get("id"), "result": result}
                    payload = json.dumps(body).encode()
                    if not owner.stateful:
                        payload = b"event: message\nid: mock-event\ndata: " + payload + b"\n\n"
                        self._record("POST", 200)
                        self._send(200, payload, content_type="text/event-stream")
                    else:
                        self._record("POST", 200)
                        self._send(200, payload)
                    return
                if method == "tools/call":
                    body = {
                        "jsonrpc": "2.0",
                        "id": request.get("id"),
                        "result": {"content": [{"type": "text", "text": "mock result"}]},
                    }
                    self._record("POST", 200)
                    self._send(200, json.dumps(body).encode())
                    return
                self._record("POST", 400)
                self._send(400)

            def do_GET(self) -> None:
                if not self._authorized("GET"):
                    return
                owner._get_count += 1
                if owner.sse_get and owner._get_count == 1:
                    payload = b"id: mock-event\ndata: resume\n\n"
                    self._record("GET", 200)
                    self._send(200, payload, content_type="text/event-stream")
                    return
                self._record("GET", 405)
                self._send(405)

            def do_DELETE(self) -> None:
                if not self._authorized("DELETE"):
                    return
                self._record("DELETE", 204)
                self._send(204)

        return Handler


if __name__ == "__main__":
    with AuthenticatedMockMCPServer(token="local-test-token", stateful=True) as server:
        print(server.endpoint)
