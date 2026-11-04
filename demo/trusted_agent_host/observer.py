"""Test-only observer between the gateway and the filesystem MCP bridge.

Forwards every MCP request unchanged (method, headers, body, streaming GET
responses) and independently counts ``tools/call`` requests by tool name and
request id. It never records arguments or content: gateway decision logs
alone are not backend-execution evidence.
"""
from __future__ import annotations

import argparse
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen-port", type=int, default=8898)
    parser.add_argument("--upstream", required=True)
    args = parser.parse_args()
    state = {"tools_calls": 0, "entries": []}
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _forward(self, method: str) -> None:
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(length) if length else None
            if method == "POST" and body:
                try:
                    payload = json.loads(body)
                    if payload.get("method") == "tools/call" and "id" in payload:
                        params = payload.get("params", {})
                        entry = {"tool": str(params.get("name")),
                                 "request_id": str(payload.get("id"))}
                        with lock:
                            state["tools_calls"] += 1
                            state["entries"].append(entry)
                except ValueError:
                    pass
            request = urllib.request.Request(
                args.upstream, data=body, method=method,
                headers={key: value for key, value in self.headers.items()
                         if key.lower() not in {"host", "content-length"}})
            if body is not None:
                request.add_header("Content-Length", str(len(body)))
            try:
                response = urllib.request.urlopen(request, timeout=30)
            except urllib.error.HTTPError as error:
                response = error
            except OSError:
                self.send_response(502)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            with response:
                self.send_response(response.status)
                for key, value in response.headers.items():
                    if key.lower() in {"content-type", "mcp-session-id", "retry-after"}:
                        self.send_header(key, value)
                if method == "GET":
                    # Stream the upstream SSE channel progressively.
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    while True:
                        # read() waits to fill the buffer and hides small SSE heartbeats.
                        chunk = response.read1(65536)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        self.wfile.flush()
                    return
                content = response.read()
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)

        def do_POST(self) -> None:
            self._forward("POST")

        def do_GET(self) -> None:
            if self.path == "/health":
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")
                return
            if self.path == "/__observer_status":
                with lock:
                    body = json.dumps(state).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self._forward("GET")

        def do_DELETE(self) -> None:
            self._forward("DELETE")

        def log_message(self, *_args) -> None:
            return

    ThreadingHTTPServer(("0.0.0.0", args.listen_port), Handler).serve_forever()


if __name__ == "__main__":
    main()
