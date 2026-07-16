from __future__ import annotations

import json
import socket
import threading
import time
from collections import deque
from contextlib import AbstractContextManager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse
import weakref


class _Server(ThreadingHTTPServer):
    daemon_threads = False
    block_on_close = True
    allow_reuse_address = True

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._owned_threads_lock = threading.Lock()
        self._owned_threads: weakref.WeakSet[threading.Thread] = weakref.WeakSet()
        super().__init__(*args, **kwargs)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        with self._owned_threads_lock:
            self._owned_threads.add(threading.current_thread())
        super().process_request_thread(request, client_address)

    def owned_threads_snapshot(self) -> tuple[threading.Thread, ...]:
        with self._owned_threads_lock:
            return tuple(thread for thread in self._owned_threads if thread.is_alive())

    def handle_error(self, _request: object, _client_address: object) -> None:
        return


class ResilientHTTPTestServer(AbstractContextManager["ResilientHTTPTestServer"]):
    def __init__(self) -> None:
        self.condition = threading.Condition()
        self.records: list[dict[str, Any]] = []
        self.events: deque[tuple[str, dict[str, Any]]] = deque()
        self.deleted_sessions: list[str] = []
        self.initialize_count = 0
        self.executed_tool_calls = 0
        self.profile_counts: dict[tuple[str, ...], int] = {}
        self.session_ordinals: dict[str, int] = {}
        self.profile_sessions: dict[str, str] = {}
        self.resume_responses: dict[str, dict[str, Any]] = {}
        self.release_resume_listener = threading.Event()
        self.recovery_order_violations = 0
        self.recovery_restore_started = threading.Event()
        self.release_recovery_restore = threading.Event()
        self.stopping = False
        self.release_slow_delete = threading.Event()
        self.slow_delete_started = threading.Event()
        self.slow_delete_finished = threading.Event()
        self.release_slow_listener = threading.Event()
        self.slow_listener_started = threading.Event()
        self.slow_listener_finished = threading.Event()
        self.pressure_filled = threading.Event()
        self.release_pressure = threading.Event()
        self.release_non2xx_body = threading.Event()
        self._server = _Server(("127.0.0.1", 0), _handler_for(self))
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "ResilientHTTPTestServer":
        self._thread.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.release_slow_delete.set()
        self.release_slow_listener.set()
        self.release_resume_listener.set()
        self.release_recovery_restore.set()
        self.release_pressure.set()
        self.release_non2xx_body.set()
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

    def _owned_threads_snapshot(self) -> tuple[threading.Thread, ...]:
        threads = (self._thread, *self._server.owned_threads_snapshot())
        return tuple(thread for thread in threads if thread.is_alive())


def _handler_for(state: ResilientHTTPTestServer) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "TraceGuardResilientHTTP/0.2.0"

        def do_POST(self) -> None:
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            request = json.loads(raw.decode("utf-8"))
            profile = urlparse(self.path).path.strip("/")
            profile_instance = self.path.lstrip("/")
            self._record("POST", raw)
            count = state.profile_counts.get((profile, "POST"), 0) + 1
            state.profile_counts[(profile, "POST")] = count
            session_id = (
                _session_for(state, profile_instance, request)
                if request.get("method") == "initialize"
                else self.headers.get("Mcp-Session-Id", "session-1")
            )
            method = request.get("method")
            if profile in {
                "expire-once",
                "expire-notify-fail",
                "expire-restore-block",
            } and method == "notifications/initialized":
                with state.condition:
                    state.profile_counts[("initialized", profile, session_id)] = (
                        state.profile_counts.get(("initialized", profile, session_id), 0) + 1
                    )
                    state.condition.notify_all()
                if profile == "expire-notify-fail" and state.session_ordinals.get(session_id, 1) > 1:
                    self._send(503, b"")
                    return
                if profile == "expire-restore-block" and state.session_ordinals.get(session_id, 1) > 1:
                    state.recovery_restore_started.set()
                    state.release_recovery_restore.wait(2)
            if profile == "ambiguous-delivery" and method == "notifications/initialized":
                with state.condition:
                    key = ("received", profile, str(method))
                    state.profile_counts[key] = state.profile_counts.get(key, 0) + 1
                    state.condition.notify_all()
                self.close_connection = True
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.connection.close()
                return
            if "id" not in request:
                if profile == "listener-expire":
                    with state.condition:
                        state.profile_counts[("listener-ready", session_id)] = 1
                        state.condition.notify_all()
                self._send(202, b"", session_id=session_id)
                return
            if profile == "retry-503" and request.get("method") == "tools/list":
                retry_key = ("retry", profile, session_id)
                retry_count = state.profile_counts.get(retry_key, 0)
                state.profile_counts[retry_key] = retry_count + 1
                if retry_count == 0:
                    self._send(503, b"", retry_after="0.01")
                    return
            if profile == "retry-after-date" and request.get("method") == "tools/list":
                retry_key = ("retry", profile, session_id)
                retry_count = state.profile_counts.get(retry_key, 0)
                state.profile_counts[retry_key] = retry_count + 1
                if retry_count == 0:
                    self._send(
                        503,
                        b"",
                        retry_after="Wed, 01 Jan 2025 00:00:02 GMT",
                    )
                    return
            if profile == "retry-sequence" and method == "tools/list":
                retry_key = ("retry", profile, session_id)
                retry_count = state.profile_counts.get(retry_key, 0)
                state.profile_counts[retry_key] = retry_count + 1
                if retry_count < 2:
                    self._send(503, b"")
                    return
            if profile == "retry-deadline" and method == "tools/list":
                self._send(503, b"", retry_after="1")
                return
            if profile == "retry-exhaust" and method == "tools/list":
                self._send(503, b"")
                return
            if method == "tools/list" and profile.startswith("non2xx-"):
                session_number = state.session_ordinals.get(session_id, 1)
                retry_key = ("non2xx", profile, session_id)
                fault_count = state.profile_counts.get(retry_key, 0)
                should_fault = (
                    profile != "non2xx-503-stalled" and session_number == 1
                ) or (profile == "non2xx-503-stalled" and fault_count == 0)
                state.profile_counts[retry_key] = fault_count + 1
                if should_fault:
                    status = 410 if profile == "non2xx-410-incomplete" else (
                        503 if profile == "non2xx-503-stalled" else 404
                    )
                    self.send_response(status)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(2_000_000))
                    self.end_headers()
                    try:
                        if profile == "non2xx-404-oversized":
                            self.wfile.write(b"x" * 2_000_000)
                        else:
                            self.wfile.write(b"x")
                            self.wfile.flush()
                            if profile.endswith("stalled"):
                                state.release_non2xx_body.wait(2)
                    except OSError:
                        pass
                    if profile == "non2xx-410-incomplete":
                        self.close_connection = True
                    return
            if profile == "reinit-fail" and request.get("method") == "initialize":
                if state.session_ordinals.get(session_id, 1) > 1:
                    self._send(503, b"")
                    return
            if profile in {
                "expire-once",
                "expire-twice",
                "expire-notify-fail",
                "expire-restore-block",
            } and request.get("method") == "tools/call":
                session_number = state.session_ordinals.get(session_id, 1)
                expired = profile == "expire-twice" or session_number % 2 == 1
                if expired:
                    self._send(410, b"")
                    return
                with state.condition:
                    state.executed_tool_calls += 1
            if profile == "reinit-fail" and request.get("method") == "tools/list":
                self._send(410, b"")
                return
            if (
                profile == "ambiguous-tool" and method == "tools/call"
            ) or (
                profile == "ambiguous-delivery" and method == "tools/call"
            ):
                with state.condition:
                    state.profile_counts[("received", profile, str(method))] = (
                        state.profile_counts.get(("received", profile, str(method)), 0) + 1
                    )
                    if method == "tools/call":
                        state.executed_tool_calls += 1
                    state.condition.notify_all()
                self.close_connection = True
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.connection.close()
                return
            response = _response_for(state, profile, request)
            discovery = profile == "business-pressure" and request.get("id") == "discovery"
            if (
                profile in {"keepalive-pressure", "business-pressure"}
                and method != "initialize"
                and not discovery
            ):
                with state.condition:
                    state.events.append((session_id, response))
                    state.condition.notify_all()
                state.release_pressure.wait(2)
                self._send(202, b"", session_id=session_id)
                return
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
            if profile == "disconnect-resume" and request.get("method") != "initialize":
                with state.condition:
                    state.events.append((session_id, response))
                    state.condition.notify_all()
                self._send(202, b"", session_id=session_id)
                return
            if profile == "listener-expire" and request.get("method") != "initialize":
                if request.get("method") == "tools/call":
                    with state.condition:
                        state.executed_tool_calls += 1
                with state.condition:
                    state.events.append((session_id, response))
                    state.profile_counts[("listener-ready", session_id)] = 1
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
            listener_session = self.headers.get("Mcp-Session-Id", "")
            get_key = ("listener", profile, listener_session)
            get_count = state.profile_counts.get(get_key, 0) + 1
            state.profile_counts[get_key] = get_count
            if (
                profile in {"expire-once", "expire-notify-fail", "expire-restore-block"}
                and state.session_ordinals.get(listener_session, 1) > 1
                and not state.profile_counts.get(("initialized", profile, listener_session))
            ):
                with state.condition:
                    state.recovery_order_violations += 1
                    state.condition.notify_all()
                self._send(409, b"")
                return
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
            if profile in {
                "get-unsupported",
                "slow-delete",
                "retry-sequence",
                "retry-deadline",
                "retry-exhaust",
            }:
                self._send(405, b"")
                return
            if profile == "listener-exhaust":
                self._send(503, b"")
                return
            if profile == "listener-expire":
                session_number = state.session_ordinals.get(listener_session, 1)
                if session_number % 2 == 1:
                    with state.condition:
                        while (
                            not state.profile_counts.get(("listener-ready", listener_session))
                            and not state.stopping
                        ):
                            state.condition.wait(0.05)
                        if state.stopping:
                            return
                    self._send(410, b"")
                    return
            if profile == "disconnect-resume":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                if get_count == 1:
                    with state.condition:
                        while not state.events and not state.stopping:
                            state.condition.wait(0.05)
                        if state.stopping:
                            return
                        _session, response = state.events.popleft()
                    state.resume_responses[listener_session] = response
                else:
                    response = state.resume_responses[listener_session]
                payload = json.dumps(response, ensure_ascii=False)
                self.wfile.write(f"id: event-1\nretry: 10\ndata: {payload}\n\n".encode("utf-8"))
                self.wfile.flush()
                if get_count == 1:
                    self.close_connection = True
                    return
                while not state.stopping and not state.release_resume_listener.wait(0.01):
                    pass
                return
            if profile in {"keepalive-pressure", "business-pressure"}:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                with state.condition:
                    match = next(
                        (item for item in state.events if item[0] == listener_session),
                        None,
                    )
                    while match is None and not state.stopping:
                        state.condition.wait(0.01)
                        match = next(
                            (item for item in state.events if item[0] == listener_session),
                            None,
                        )
                    if state.stopping:
                        return
                    state.events.remove(match)
                    _session, response = match
                first = json.dumps(response, ensure_ascii=False)
                self.wfile.write(f"id: business-1\ndata: {first}\n\n".encode("utf-8"))
                if profile == "keepalive-pressure":
                    for index in range(32):
                        self.wfile.write(f"id: keepalive-{index}\n: pressure\n\n".encode("utf-8"))
                else:
                    notification = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "method": "notifications/progress",
                            "params": {"progress": 1},
                        },
                        separators=(",", ":"),
                    )
                    self.wfile.write(
                        f"id: business-2\ndata: {notification}\n\n".encode("utf-8")
                    )
                self.wfile.write(b":" + (b"p" * 65_536) + b"\n\n")
                self.wfile.flush()
                state.pressure_filled.set()
                while not state.stopping and not state.release_pressure.wait(0.01):
                    pass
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
                            try:
                                self.wfile.write(b":" + (b"h" * 65_536) + b"\n\n")
                                self.wfile.flush()
                            except OSError:
                                return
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
                        "profile": urlparse(self.path).path.strip("/"),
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
            retry_after: str | None = None,
        ) -> None:
            self.send_response(status)
            if content_type:
                self.send_header("Content-Type", content_type)
            if session_id:
                self.send_header("Mcp-Session-Id", session_id)
            if retry_after is not None:
                self.send_header("Retry-After", retry_after)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def log_message(self, _format: str, *_args: Any) -> None:
            return

    return Handler


def _session_for(
    state: ResilientHTTPTestServer,
    profile: str,
    request: dict[str, Any],
) -> str:
    if request.get("method") == "initialize":
        with state.condition:
            state.initialize_count += 1
            profile_key = ("initialize", profile)
            previous_session = state.profile_sessions.get(profile)
            previous_ordinal = state.profile_counts.get(profile_key, 0)
            ordinal = (
                1
                if previous_session is None or previous_session in state.deleted_sessions
                else previous_ordinal + 1
            )
            state.profile_counts[profile_key] = ordinal
            session_id = f"session-{state.initialize_count}"
            state.session_ordinals[session_id] = ordinal
            state.profile_sessions[profile] = session_id
            return session_id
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
                },
                {
                    "name": "fs.read",
                    "description": "Read one local file.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"path": {"type": "string"}},
                        "required": ["path"],
                    },
                },
                {
                    "name": "exec",
                    "description": "Execute a local command under TraceGuard policy.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"command": {"type": "string"}},
                        "required": ["command"],
                    },
                },
            ]
        }
    else:
        if method == "tools/call":
            result = {"content": [{"type": "text", "text": "executed"}]}
            return {"jsonrpc": "2.0", "id": request["id"], "result": result}
        result = {}
    return {"jsonrpc": "2.0", "id": request["id"], "result": result}


if __name__ == "__main__":
    with ResilientHTTPTestServer():
        threading.Event().wait()
