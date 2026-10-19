"""HTTP ingress for the protected MCP gateway."""

from __future__ import annotations

import json
import io
import ipaddress
import math
import os
import secrets
import time
from dataclasses import dataclass, field
import queue
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from traceguard.gateway_auth import GatewayCredentials, GatewayPrincipal
from traceguard.mcp_http import StreamableHTTPBackend
from traceguard.mcp_proxy import MCPGuardProxy
from traceguard.mcp_stdio import MCPStdioProxy
from traceguard.observability import MetricRegistry, correlation_hash
from traceguard.metrics_http import render_prometheus
from traceguard.policy_loader import load_policy_config
from traceguard.runtime import TraceGuardRuntime
from traceguard.tool_bindings import ToolBindingRegistry
from traceguard.tracing import TraceRecorder

_IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def _parse_metrics_networks(value: str | tuple[str, ...]) -> tuple[_IPNetwork, ...]:
    entries = value.split(",") if isinstance(value, str) else value
    try:
        return tuple(ipaddress.ip_network(entry.strip(), strict=False) for entry in entries if entry.strip())
    except ValueError as exc:
        raise ValueError("gateway metrics allowlist must contain valid IP networks") from exc


def _metrics_peer_allowed(peer: str, networks: tuple[_IPNetwork, ...]) -> bool:
    try:
        address = ipaddress.ip_address(peer.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address.is_loopback or any(
        network.version == address.version and address in network for network in networks
    )


class _DeadlineSocketReader(io.RawIOBase):
    """Recompute the remaining budget for every buffered-reader socket read."""

    def __init__(self, connection):
        super().__init__()
        self.connection = connection
        self.stream = connection.makefile("rb", buffering=0)
        self.deadline = 0.0

    def readable(self):
        return True

    def check_deadline(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("request read deadline exceeded")
        return remaining

    def readinto(self, buffer):
        self.connection.settimeout(self.check_deadline())
        return self.stream.readinto(buffer)

    def close(self):
        try:
            self.stream.close()
        finally:
            super().close()


class GatewayHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    allow_reuse_port = False

    def __init__(self, server_address, RequestHandlerClass, bind_and_activate=True,
                 *, max_connections=128):
        if type(max_connections) is not int or max_connections < 1:
            raise ValueError("max_connections must be a positive integer")
        self._connection_slots = threading.BoundedSemaphore(max_connections)
        super().__init__(server_address, RequestHandlerClass, bind_and_activate)

    def process_request(self, request, client_address):
        # Admission precedes thread creation and HTTP parsing. Never wait here:
        # a slow client must not block the accept loop or create queued threads.
        if not self._connection_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._connection_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._connection_slots.release()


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


@dataclass
class GatewaySession:
    principal: GatewayPrincipal
    proxy: MCPStdioProxy
    audit_id: str | None
    last_seen: float = field(default_factory=time.monotonic)
    lock: Any = field(default_factory=threading.Lock)
    initialized: bool = False


def build_gateway_handler(
    *,
    endpoint: str,
    policy_path: str,
    timeout: float = 10.0,
    audit_session: Callable[[], tuple] | None = None,
    backend_factory: Callable[..., Any] = StreamableHTTPBackend,
    credentials_path: str | None = None,
    max_sessions: int = 128,
    max_sessions_per_principal: int = 32,
    session_ttl: float = 1800.0,
    metrics: MetricRegistry | None = None,
    metrics_allowed_networks: str | tuple[str, ...] | None = None,
    tool_bindings: ToolBindingRegistry | None = None,
) -> type[BaseHTTPRequestHandler]:
    credentials = GatewayCredentials(credentials_path or os.environ.get("TRACEGUARD_GATEWAY_CREDENTIALS_FILE", ""))
    if (type(max_sessions) is not int or max_sessions < 1
            or type(max_sessions_per_principal) is not int
            or max_sessions_per_principal < 1 or session_ttl <= 0):
        raise ValueError("gateway session limits must be positive")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("gateway timeout must be positive and finite")
    metrics_networks = _parse_metrics_networks(
        os.environ.get("TRACEGUARD_GATEWAY_METRICS_ALLOW_CIDRS", "")
        if metrics_allowed_networks is None else metrics_allowed_networks
    )
    policy_file = Path(policy_path)
    policy_lock = threading.Lock()
    policy_state = {"mtime_ns": None, "config": None}
    sessions: dict[str, GatewaySession] = {}
    sessions_lock = threading.Lock()
    gateway_metrics = metrics or MetricRegistry()
    metrics_lock = threading.Lock()
    try:
        gateway_metrics.set_gauge(
            "traceguard_gateway_max_sessions_per_principal",
            max_sessions_per_principal,
            labels={"service": "gateway"},
        )
    except ValueError:
        pass

    def principal_label(principal: GatewayPrincipal) -> str:
        return correlation_hash(principal.client_id)

    def set_active_metric(principal: GatewayPrincipal, count: int) -> None:
        with metrics_lock:
            try:
                gateway_metrics.set_gauge(
                    "gateway_principal_active_sessions", count,
                    labels={"principal_hash": principal_label(principal)},
                )
            except ValueError:
                pass

    def inc_metric(name: str, principal: GatewayPrincipal) -> None:
        with metrics_lock:
            try:
                gateway_metrics.inc(name, labels={"principal_hash": principal_label(principal)})
            except ValueError:
                pass

    def current_policy():
        modified_at = policy_file.stat().st_mtime_ns
        with policy_lock:
            if policy_state["config"] is None or policy_state["mtime_ns"] != modified_at:
                policy_state["config"] = load_policy_config(policy_path)
                policy_state["mtime_ns"] = modified_at
            return policy_state["config"]

    def retire(session_id, session):
        with sessions_lock:
            if sessions.get(session_id) is session:
                del sessions[session_id]
                active = sum(
                    item.principal.client_id == session.principal.client_id
                    for item in sessions.values()
                )
            else:
                active = None
        session.proxy.close()
        if active is not None:
            set_active_metric(session.principal, active)

    def expire_sessions():
        expired = []
        with sessions_lock:
            for sid, session in list(sessions.items()):
                if time.monotonic() - session.last_seen >= session_ttl and session.lock.acquire(blocking=False):
                    del sessions[sid]
                    expired.append(session)
        for session in expired:
            try:
                session.proxy.close()
            finally:
                session.lock.release()
            with sessions_lock:
                active = sum(
                    item.principal.client_id == session.principal.client_id
                    for item in sessions.values()
                )
            set_active_metric(session.principal, active)

    class GatewayHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            super().setup()
            self.rfile.close()
            self._deadline_reader = _DeadlineSocketReader(self.connection)
            self.rfile = io.BufferedReader(self._deadline_reader)

        def handle_one_request(self):
            self._deadline_reader.deadline = time.monotonic() + timeout
            try:
                super().handle_one_request()
            finally:
                self.connection.settimeout(timeout)

        def parse_request(self):
            parsed = super().parse_request()
            self._deadline_reader.check_deadline()
            # Buffered body bytes remain available, but body reads have their
            # own absolute budget starting when header parsing completes.
            self._deadline_reader.deadline = time.monotonic() + timeout
            self.connection.settimeout(timeout)
            return parsed

        @staticmethod
        def expire_sessions():
            expire_sessions()

        @staticmethod
        def close_sessions():
            with sessions_lock:
                remaining = list(sessions.values())
                sessions.clear()
            for session in remaining:
                with session.lock:
                    session.proxy.close()
                set_active_metric(session.principal, 0)

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json({"ok": True})
            elif self.path == "/metrics":
                if not _metrics_peer_allowed(self.client_address[0], metrics_networks):
                    self._send_json({"error": "forbidden"}, status=403)
                    return
                with metrics_lock:
                    body = render_prometheus(gateway_metrics).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True
                self.wfile.write(body)
            elif self.path == "/mcp":
                if self._authenticate() is not None:
                    self._send_json({"error": "stream_not_supported"}, status=405)
            else:
                self._send_json({"error": "not_found"}, status=404)

        def _authenticate(self):
            try:
                values = self.headers.get_all("Authorization", [])
                principal = credentials.authenticate(values[0] if len(values) == 1 else "")
            except Exception:
                self._send_json({"error": "authentication_unavailable"}, status=503)
                return None
            if principal is None:
                self._send_json({"error": "unauthorized"}, status=401)
            return principal

        def _get_session(self, principal):
            expire_sessions()
            values = self.headers.get_all("Mcp-Session-Id", [])
            sid = values[0] if len(values) == 1 else ""
            with sessions_lock:
                session = sessions.get(sid)
                if session is not None and session.principal != principal:
                    session = None
                if session is not None and not session.lock.acquire(blocking=False):
                    self._send_json({"error": "session_busy"}, status=409)
                    return None, None
            if session is None:
                self._send_json({"error": "unknown_session"}, status=404)
                return None, None
            session.last_seen = time.monotonic()
            return sid, session

        def do_DELETE(self) -> None:
            if self.path != "/mcp":
                self._send_json({"error": "not_found"}, status=404)
                return
            principal = self._authenticate()
            if principal is None:
                return
            sid, session = self._get_session(principal)
            if session is None:
                return
            try:
                retire(sid, session)
            finally:
                session.lock.release()
            self._send_json({}, status=200)

        def do_POST(self) -> None:
            if self.path != "/mcp":
                self._send_json({"error": "not_found"}, status=404)
                return
            principal = self._authenticate()
            if principal is None:
                return
            if "application/json" not in self.headers.get("Content-Type", "").lower():
                self._send_json({"error": "invalid_content_type"}, status=415)
                return
            try:
                lengths = self.headers.get_all("Content-Length", [])
                if len(lengths) != 1 or self.headers.get("Transfer-Encoding"):
                    raise ValueError
                length = int(lengths[0])
                if length <= 0 or length > 1_048_576:
                    raise ValueError
                self.connection.settimeout(timeout)
                try:
                    self._deadline_reader.check_deadline()
                    raw = self.rfile.read(length)
                    self._deadline_reader.check_deadline()
                finally:
                    # Do not carry the last short receive budget into writes
                    # or the independently timed backend request.
                    self.connection.settimeout(timeout)
                payload = json.loads(raw.decode("utf-8"))
                if (not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0"
                        or not isinstance(payload.get("params", {}), dict)):
                    raise ValueError
                method = payload.get("method")
                if method not in {"initialize", "notifications/initialized", "ping", "tools/list", "tools/call"}:
                    self._send_json({"error": "unsupported_method"}, status=400)
                    return
                if method != "notifications/initialized" and ("id" not in payload or not isinstance(payload["id"], (str, int)) or isinstance(payload["id"], bool)):
                    raise ValueError
                if method == "tools/call":
                    params = payload.get("params", {})
                    if not isinstance(params.get("name"), str) or not isinstance(params.get("arguments", {}), dict):
                        raise ValueError
            except (OSError, UnicodeDecodeError, ValueError):
                self._send_json({"error": "invalid_json_rpc"}, status=400)
                return

            sid = None
            session = None
            store = None
            close_store = False
            release_store = None
            try:
                if method == "initialize":
                    if self.headers.get_all("Mcp-Session-Id"):
                        self._send_json({"error": "session_already_initialized"}, status=409)
                        return
                    expire_sessions()
                    # Reserve capacity before creating a backend. No shared backend pool:
                    # every upstream transport belongs exclusively to one authenticated session.
                    with sessions_lock:
                        if len(sessions) >= max_sessions:
                            self._send_json({"error": "session_capacity_exceeded"}, status=503)
                            return
                        # Count by stable client identity so credential rotation cannot
                        # bypass the admission budget for an existing principal.
                        principal_sessions = sum(
                            session.principal.client_id == principal.client_id
                            for session in sessions.values()
                        )
                        if principal_sessions >= max_sessions_per_principal:
                            inc_metric("gateway_principal_session_rejections", principal)
                            self._send_json(
                                {"error": "principal_session_capacity_exceeded"},
                                status=429, retry_after=1,
                            )
                            return
                        proxy = MCPStdioProxy(
                            guard=MCPGuardProxy(TraceGuardRuntime(
                                policy_config=current_policy(), workspace_root=principal.workspace_root,
                                tool_bindings=tool_bindings,
                            )),
                            backend=backend_factory(endpoint, timeout=timeout),
                            user_request=principal.user_request, mcp_server="gateway-backend",
                        )
                        session = GatewaySession(principal, proxy, None)
                        session.lock.acquire()
                        sid = secrets.token_urlsafe(32)
                        sessions[sid] = session
                        set_active_metric(principal, principal_sessions + 1)
                else:
                    sid, session = self._get_session(principal)
                    if session is None:
                        return
                    if not session.initialized:
                        self._send_json({"error": "session_not_initialized"}, status=409)
                        return
                if audit_session:
                    audit = audit_session()
                    store, _unused_id, close_store, _deferred_audit, release_store = (*audit, None, None, None)[:5]
                    if session.audit_id is None and store is not None:
                        session.audit_id = store.create_session(
                            kind="gateway_http", name="gateway-backend", user_request="",
                            metadata={"client_id": principal.client_id},
                        )
                recorder = TraceRecorder(session_id=session.audit_id)
                proxy = session.proxy
                proxy.guard = MCPGuardProxy(TraceGuardRuntime(
                    recorder=recorder, policy_config=current_policy(),
                    workspace_root=principal.workspace_root,
                    tool_bindings=tool_bindings,
                    runtime_context={"entrypoint": "gateway_http", "mcp_server": "gateway-backend"},
                ))
                proxy.audit_store, proxy.session_id = store, session.audit_id
                response = proxy.handle_request(payload)
                if method == "initialize":
                    if not isinstance(response, dict) or "result" not in response or "error" in response:
                        raise ValueError("backend initialization failed")
                    session.initialized = True
                if store is not None and recorder.events:
                    if hasattr(store, "add_events"):
                        store.add_events(session.audit_id, recorder.events)
                    else:
                        for event in recorder.events:
                            store.add_event(session.audit_id, event)
                session.last_seen = time.monotonic()
            except Exception as exc:
                # An ambiguous failure must never leave a usable session with incomplete taint.
                if isinstance(exc, TimeoutError):
                    inc_metric("gateway_principal_upstream_timeouts", principal)
                if session is not None:
                    retire(sid, session)
                self._send_json({"jsonrpc": "2.0", "id": payload.get("id"), "error": {"code": -32000, "message": "TraceGuard gateway error"}}, status=502)
                return
            finally:
                if session is not None:
                    session.proxy.audit_store = None
                    session.lock.release()
                if close_store and store is not None:
                    store.close()
                if release_store is not None:
                    release_store(store)
            self._send_json(response or {}, status=202 if response is None else 200, session_id=sid)

        def _send_json(
            self, payload: dict[str, Any], *, status: int = 200,
            session_id: str | None = None, retry_after: int | None = None,
        ) -> None:
            body = b"" if status == 202 else json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            if status == 401:
                self.send_header("WWW-Authenticate", 'Bearer realm="traceguard"')
            if retry_after is not None:
                self.send_header("Retry-After", str(retry_after))
            if session_id is not None:
                self.send_header("Mcp-Session-Id", session_id)
            self.end_headers()
            self.close_connection = True
            self.wfile.write(body)

        def log_message(self, _format: str, *_args: Any) -> None:
            return None

    return GatewayHandler


def run_gateway_http(*, host: str, port: int, **kwargs: Any) -> None:
    handler = build_gateway_handler(**kwargs)
    server = GatewayHTTPServer((host, port), handler)
    stop = threading.Event()

    def reap():
        while not stop.wait(30):
            # Use the normal lookup expiry path without a background audit connection.
            # The handler owns cleanup; shutdown below closes any remaining sessions.
            handler.expire_sessions()

    reaper = threading.Thread(target=reap, daemon=True)
    reaper.start()
    try:
        server.serve_forever()
    finally:
        stop.set()
        server.server_close()
        handler.close_sessions()
