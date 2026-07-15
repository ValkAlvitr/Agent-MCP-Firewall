from __future__ import annotations

import json
import threading
import time
from collections import deque
from contextlib import AbstractContextManager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, _request: object, _client_address: object) -> None:
        return


class ResilientHTTPTestServer(AbstractContextManager["ResilientHTTPTestServer"]):
    def __init__(self) -> None:
        self.condition = threading.Condition()
        self.records: list[dict[str, Any]] = []
        self.events: deque[tuple[str, dict[str, Any]]] = deque()
        self.deleted_sessions: list[str] = []
        self.initialize_count = 0
        self.stopping = False
        self.release_slow_delete = threading.Event()
        self.slow_delete_started = threading.Event()
        self.slow_delete_finished = threading.Event()
        self.release_slow_listener = threading.Event()
        self.slow_listener_started = threading.Event()
        self.slow_listener_finished = threading.Event()
        self._server = _Server(("127.0.0.1", 0), _handler_for(self))
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "ResilientHTTPTestServer":
        self._thread.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.release_slow_delete.set()
        self.release_slow_listener.set()
        with self.condition:
            self.stopping = True
            self.condition.notify_all()
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)

    def endpoint(self, profile: str) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}/{profile}"

    def wait_for_method(self, method: str, count: int = 1, timeout: float = 2) -> list[dict[str, Any]]:
        deadline = time.monotonic() + timeout
        with self.condition:
            while sum(record["method"] == method for record in self.records) < count:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AssertionError(f"timed out waiting for {method}")
                self.condition.wait(remaining)
            return [record for record in self.records if record["method"] == method]


def _handler_for(state: ResilientHTTPTestServer) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "TraceGuardResilientHTTP/0.2.0"

        def do_POST(self) -> None:
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            request = json.loads(raw.decode("utf-8"))
            profile = urlparse(self.path).path.strip("/")
            self._record("POST", raw)
            session_id = (
                _session_for(state, request)
                if request.get("method") == "initialize"
                else self.headers.get("Mcp-Session-Id", "session-1")
            )
            if "id" not in request:
                self._send(202, b"", session_id=session_id)
                return
            response = _response_for(state, profile, request)
            if profile == "post-sse":
                data = json.dumps(response, ensure_ascii=False)
                body = f": keepalive\n\nevent: message\ndata: {data}\n\n".encode("utf-8")
                self._send(200, body, "text/event-stream", session_id)
                return
            if profile in {"stream", "fragmented", "wrong-id"} and request.get("method") != "initialize":
                if profile == "wrong-id":
                    response = dict(response)
                    response["id"] = "wrong-request-id"
                with state.condition:
                    state.events.append((session_id, response))
                    state.condition.notify_all()
                self._send(202, b"", session_id=session_id)
                return
            if profile == "get-unsupported" and request.get("method") == "wait":
                self._send(202, b"", session_id=session_id)
                return
            body = json.dumps(response, ensure_ascii=False).encode("utf-8")
            content_type = {
                "text-json": "text/plain",
                "missing-content-type": None,
                "json-content-type-params": "Application/JSON; Charset=UTF-8",
            }.get(profile, "application/json")
            self._send(200, body, content_type, session_id)

        def do_GET(self) -> None:
            profile = urlparse(self.path).path.strip("/")
            self._record("GET")
            if profile == "slow-listener":
                state.slow_listener_started.set()
                try:
                    self.connection.sendall(b"HTTP/1.1 200 OK\r\nX-Slow: ")
                    while not state.release_slow_listener.wait(0.01):
                        self.connection.sendall(b"x")
                    self.connection.sendall(b"\r\nContent-Type: text/event-stream\r\n\r\n")
                except OSError:
                    pass
                finally:
                    state.slow_listener_finished.set()
                return
            if profile in {"get-unsupported", "slow-delete"}:
                self._send(405, b"")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            try:
                self.wfile.write(b": connected\n\n")
                self.wfile.flush()
                while True:
                    with state.condition:
                        session_id = self.headers.get("Mcp-Session-Id", "")
                        match = next((item for item in state.events if item[0] == session_id), None)
                        if match is None and not state.stopping:
                            state.condition.wait(0.05)
                            continue
                        if state.stopping:
                            return
                        state.events.remove(match)
                    event_payload = f"event: message\ndata: {json.dumps(match[1], ensure_ascii=False)}\n\n".encode("utf-8")
                    padding = b":" + (b"x" * 65_536) + b"\n\n"
                    pieces = (
                        [event_payload + padding]
                        if profile != "fragmented"
                        else [event_payload[index:index + 1] for index in range(len(event_payload))] + [padding]
                    )
                    for piece in pieces:
                        self.wfile.write(piece)
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                return

        def do_DELETE(self) -> None:
            self._record("DELETE")
            with state.condition:
                state.deleted_sessions.append(self.headers.get("Mcp-Session-Id", ""))
                state.condition.notify_all()
            if urlparse(self.path).path.strip("/") == "slow-delete":
                state.slow_delete_started.set()
                try:
                    self.connection.sendall(b"HTTP/1.1 204 No Content\r\nX-Slow: ")
                    while not state.release_slow_delete.wait(0.01):
                        self.connection.sendall(b"x")
                    self.connection.sendall(b"\r\nContent-Length: 0\r\n\r\n")
                except OSError:
                    pass
                finally:
                    state.slow_delete_finished.set()
                return
            self._send(204, b"")

        def _record(self, method: str, body: bytes = b"") -> None:
            with state.condition:
                state.records.append(
                    {
                        "method": method,
                        "headers": {key.lower(): value for key, value in self.headers.items()},
                        "body": bytes(body),
                    }
                )
                state.condition.notify_all()

        def _send(
            self,
            status: int,
            body: bytes,
            content_type: str | None = None,
            session_id: str | None = None,
        ) -> None:
            self.send_response(status)
            if content_type:
                self.send_header("Content-Type", content_type)
            if session_id:
                self.send_header("Mcp-Session-Id", session_id)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def log_message(self, _format: str, *_args: Any) -> None:
            return

    return Handler


def _session_for(state: ResilientHTTPTestServer, request: dict[str, Any]) -> str:
    if request.get("method") == "initialize":
        with state.condition:
            state.initialize_count += 1
            return f"session-{state.initialize_count}"
    return str(request.get("_session", "")) or "session-1"


def _response_for(
    _state: ResilientHTTPTestServer,
    _profile: str,
    request: dict[str, Any],
) -> dict[str, Any]:
    method = request.get("method")
    if method == "initialize":
        if _profile == "init-error":
            return {
                "jsonrpc": "2.0",
                "id": request["id"],
                "error": {"code": -32000, "message": "initialization rejected"},
            }
        result: dict[str, Any] = {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "resilient-http", "version": "0.2.0"},
        }
    elif method == "tools/list":
        result = {
            "tools": [
                {
                    "name": "echo",
                    "description": "Return 你好 input.",
                    "inputSchema": {"type": "object"},
                }
            ]
        }
    else:
        result = {}
    return {"jsonrpc": "2.0", "id": request["id"], "result": result}


if __name__ == "__main__":
    with ResilientHTTPTestServer():
        threading.Event().wait()
