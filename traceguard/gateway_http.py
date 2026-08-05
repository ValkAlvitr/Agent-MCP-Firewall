"""Private HTTP ingress for the protected MCP gateway."""

from __future__ import annotations

import json
import queue
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from traceguard.mcp_http import StreamableHTTPBackend
from traceguard.mcp_proxy import MCPGuardProxy
from traceguard.mcp_stdio import MCPStdioProxy
from traceguard.policy_loader import load_policy_config
from traceguard.runtime import TraceGuardRuntime
from traceguard.tracing import TraceRecorder


class GatewayHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    allow_reuse_port = True


class BoundedResourcePool:
    def __init__(self, factory: Callable[[], Any], *, size: int) -> None:
        if size < 1:
            raise ValueError("pool size must be positive")
        self._items: queue.Queue[Any] = queue.Queue(maxsize=size)
        for _ in range(size):
            self._items.put(factory())

    def borrow(self, *, timeout: float | None = 5.0) -> Any:
        if timeout is None:
            return self._items.get()
        return self._items.get(timeout=timeout)

    def release(self, item: Any) -> None:
        self._items.put_nowait(item)


def build_gateway_handler(
    *,
    endpoint: str,
    policy_path: str,
    timeout: float = 10.0,
    audit_session: Callable[[], tuple[Any | None, str | None]] | None = None,
    backend_factory: Callable[..., Any] = StreamableHTTPBackend,
) -> type[BaseHTTPRequestHandler]:
    policy_file = Path(policy_path)
    policy_lock = threading.Lock()
    policy_state = {"mtime_ns": None, "config": None}

    def current_policy():
        modified_at = policy_file.stat().st_mtime_ns
        with policy_lock:
            if policy_state["config"] is None or policy_state["mtime_ns"] != modified_at:
                policy_state["config"] = load_policy_config(policy_path)
                policy_state["mtime_ns"] = modified_at
            return policy_state["config"]

    class GatewayHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json({"ok": True})
            else:
                self._send_json({"error": "not_found"}, status=404)

        def do_POST(self) -> None:
            if self.path != "/mcp":
                self._send_json({"error": "not_found"}, status=404)
                return
            if "application/json" not in self.headers.get("Content-Type", "").lower():
                self._send_json({"error": "invalid_content_type"}, status=415)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 1_048_576:
                    raise ValueError
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                if not isinstance(payload, dict):
                    raise ValueError
            except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
                self._send_json({"error": "invalid_json_rpc"}, status=400)
                return

            audit = audit_session() if audit_session else (None, None, False)
            store, session_id, close_store, deferred_audit, release_store = (*audit, None, None)[:5]
            backend = None
            close_backend = False
            release_backend = None
            proxy = None
            try:
                backend_result = backend_factory(endpoint, timeout=timeout)
                if isinstance(backend_result, tuple):
                    backend, close_backend, release_backend = (*backend_result, None)[:3]
                else:
                    backend, close_backend = backend_result, True
                recorder = TraceRecorder(session_id=session_id)
                proxy = MCPStdioProxy(
                    guard=MCPGuardProxy(
                        runtime=TraceGuardRuntime(
                            recorder=recorder,
                            policy_path=policy_path,
                            policy_config=current_policy(),
                            runtime_context={"entrypoint": "gateway_http", "mcp_server": "gateway-backend"},
                        )
                    ),
                    backend=backend,
                    audit_store=store,
                    session_id=session_id,
                    mcp_server="gateway-backend",
                )
                response = proxy.handle_request(payload)
                if deferred_audit and store is not None:
                    store.create_gateway_trace_outbox(
                        session_id,
                        kind="gateway_http",
                        name="gateway-backend",
                        events=recorder.events,
                        summary={"request_id": payload.get("id"), "method": payload.get("method"), "response": response},
                    )
                elif store is not None and recorder.events:
                    store.add_events(session_id, recorder.events)
            except Exception:
                self._send_json({"jsonrpc": "2.0", "id": payload.get("id"), "error": {"code": -32000, "message": "TraceGuard gateway error"}}, status=502)
                return
            finally:
                if close_backend and proxy is not None:
                    proxy.close()
                if close_store and store is not None:
                    store.close()
                if release_backend is not None:
                    release_backend(backend)
                if release_store is not None:
                    release_store(store)
            if response is None:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._send_json(response)

        def _send_json(self, payload: dict[str, Any], *, status: int = 200) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format: str, *_args: Any) -> None:
            return None

    return GatewayHandler


def run_gateway_http(*, host: str, port: int, **kwargs: Any) -> None:
    GatewayHTTPServer((host, port), build_gateway_handler(**kwargs)).serve_forever()
