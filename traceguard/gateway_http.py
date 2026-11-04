"""HTTP ingress for the protected MCP gateway."""

from __future__ import annotations

import json
import logging
import io
import hashlib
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
from traceguard.gateway_diagnostics import gateway_failure_evidence
from traceguard.mcp_http import StreamableHTTPBackend
from traceguard.mcp_proxy import MCPGuardProxy
from traceguard.mcp_stdio import MCPStdioProxy
from traceguard.observability import MetricRegistry, correlation_hash
from traceguard.metrics_http import render_prometheus
from traceguard.policy_loader import load_policy_config
from traceguard.runtime import TraceGuardRuntime
from traceguard.source_signals import encode_request_id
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
    revoked: bool = False
    closed: bool = False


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
    tool_allowlist: Any = None,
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
                session.revoked = True
                active = sum(
                    item.principal.client_id == session.principal.client_id
                    for item in sessions.values()
                )
            else:
                active = None
        close_owned_session(session)
        if active is not None:
            set_active_metric(session.principal, active)

    # Lock order: credential_lock -> sessions_lock -> non-blocking session.lock.
    # A request finishing while holding session.lock may take sessions_lock
    # (release_owned_session); global paths never block on session.lock, and
    # network closes always happen outside every lock.
    credential_lock = threading.Lock()
    active_principals = credentials.snapshot()

    def close_owned_session(session):
        # Caller must hold session.lock. `closed` only prevents repeated close
        # attempts; a raising close does not prove the upstream is gone.
        if session.closed:
            return
        session.closed = True
        try:
            session.proxy.close()
        except Exception:
            inc_metric("gateway_principal_close_errors", session.principal)

    def refresh_credentials():
        nonlocal active_principals
        detached = []
        with credential_lock:
            try:
                snapshot = credentials.snapshot()
            except Exception:
                snapshot = None
            with sessions_lock:
                active_principals = snapshot or ()
                for sid, session in list(sessions.items()):
                    if session.principal not in active_principals:
                        session.revoked = True
                        del sessions[sid]
                        detached.append(session)
                for session in detached:
                    count = sum(
                        s.principal.client_id == session.principal.client_id
                        for s in sessions.values()
                    )
                    set_active_metric(session.principal, count)
        for session in detached:
            if session.lock.acquire(blocking=False):
                try:
                    close_owned_session(session)
                finally:
                    session.lock.release()
        return snapshot

    def release_owned_session(session):
        # Make "no close needed" and "release the lock" atomic with respect to
        # detach operations so a busy session can never be skipped by both the
        # cleanup path and the finishing request.
        with sessions_lock:
            if not session.revoked:
                session.lock.release()
                return
        try:
            close_owned_session(session)
        finally:
            session.lock.release()

    def expire_sessions():
        refresh_credentials()
        expired = []
        with sessions_lock:
            for sid, session in list(sessions.items()):
                if time.monotonic() - session.last_seen >= session_ttl and session.lock.acquire(blocking=False):
                    del sessions[sid]
                    session.revoked = True
                    expired.append(session)
        for session in expired:
            try:
                close_owned_session(session)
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
                for session in remaining:
                    session.revoked = True
                sessions.clear()
            for session in remaining:
                if session.lock.acquire(blocking=False):
                    try:
                        close_owned_session(session)
                    finally:
                        session.lock.release()
            for session in remaining:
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
            # Refresh even for invalid tokens: the next request of a revoked
            # credential must also trigger resource recovery.
            snapshot = refresh_credentials()
            if snapshot is None:
                self._send_json({"error": "authentication_unavailable"}, status=503)
                return None
            try:
                values = self.headers.get_all("Authorization", [])
                principal = credentials.match(values[0] if len(values) == 1 else "", snapshot)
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
                # A session owned by another identity (or evicted by a snapshot
                # change) is hidden with 404; a caller mismatch never closes it.
                if session is not None and (session.principal != principal
                                            or session.principal not in active_principals
                                            or session.revoked):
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
                release_owned_session(session)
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
            failure_stage = 'session_setup'
            try:
                if method == "initialize":
                    if self.headers.get_all("Mcp-Session-Id"):
                        self._send_json({"error": "session_already_initialized"}, status=409)
                        return
                    expire_sessions()
                    # Reserve capacity before creating a backend. No shared backend pool:
                    # every upstream transport belongs exclusively to one authenticated session.
                    with sessions_lock:
                        if principal not in active_principals:
                            # A stale initialize whose body arrived after a snapshot
                            # change must not create a new usable backend session.
                            self._send_json({"error": "unauthorized"}, status=401)
                            return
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
                            tool_allowlist=tool_allowlist,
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
                    failure_stage = 'audit_open'
                    audit = audit_session()
                    store, _unused_id, close_store, _deferred_audit, release_store = (*audit, None, None, None)[:5]
                    if session.audit_id is None and store is not None:
                        session.audit_id = store.create_session(
                            kind="gateway_http", name="gateway-backend", user_request="",
                            metadata={
                                "client_id": principal.client_id,
                                "task_sha256": hashlib.sha256(principal.user_request.encode("utf-8")).hexdigest(),
                                "workspace_sha256": hashlib.sha256(principal.workspace_root.encode("utf-8")).hexdigest(),
                                "backend_sha256": hashlib.sha256(endpoint.encode("utf-8")).hexdigest(),
                            },
                        )
                failure_stage = 'guard_setup'
                recorder = TraceRecorder(session_id=session.audit_id)
                proxy = session.proxy
                proxy.guard = MCPGuardProxy(TraceGuardRuntime(
                    recorder=recorder, policy_config=current_policy(),
                    workspace_root=principal.workspace_root,
                    tool_bindings=tool_bindings,
                    runtime_context={"entrypoint": "gateway_http", "mcp_server": "gateway-backend"},
                ))
                proxy.audit_store, proxy.session_id = store, session.audit_id
                # The client-visible Mcp-Session-Id is the identity shared
                # with the host; audit ids stay internal to the store.
                proxy.transport_session_id = sid
                # Execution admission point: re-check credentials and session
                # state immediately before dispatch. A slow request body or an
                # audit-resource wait can straddle a snapshot change; observing
                # revocation after this point does not cancel the call.
                current_principal = self._authenticate()
                if current_principal is None:
                    return
                if current_principal != principal:
                    self._send_json({"error": "unknown_session"}, status=404)
                    return
                with sessions_lock:
                    usable = sessions.get(sid) is session and not session.revoked
                if not usable:
                    self._send_json({"error": "unknown_session"}, status=404)
                    return
                try:
                    failure_stage = 'dispatch'
                    response = proxy.handle_request(payload)
                    if method == "initialize":
                        if not isinstance(response, dict) or "result" not in response or "error" in response:
                            raise ValueError("backend initialization failed")
                        session.initialized = True
                finally:
                    failure_stage = 'audit_persist'
                    # Correlate every executed tool of this request with the
                    # server-known identity, task, and approval before the single
                    # batch persist, so backend timeouts (execution_unknown)
                    # still leave evidence. Only a server-verified approval id
                    # from this same audit session is ever recorded.
                    if method == "tools/call":
                        raw_aid = payload.get("params", {}).get("_traceguard_approval_id")
                        approval = (store.get_pending_approval(raw_aid)
                                    if store is not None and isinstance(raw_aid, str) else None)
                        verified_aid = (raw_aid if approval is not None
                                        and approval.get("session_id") == session.audit_id else None)
                        for execution in tuple(recorder.events):
                            if execution.event_type != "tool_execution_result":
                                continue
                            # Unlisted tools use an early blocked receipt
                            # without optional decision fields. They must
                            # never acquire the forwarded-call defaults.
                            default_decision = ("block" if execution.payload["execution_status"] == "blocked"
                                                else "allow")
                            execution_decision = execution.payload.get("decision", default_decision)
                            default_code = {"allow": 0, "block": 1, "ask_user": 2}[execution_decision]
                            recorder.add("gateway_request_context", execution.trace_id, {
                                "session_id": sid,
                                "request_id": encode_request_id(payload.get("id")),
                                "trace_id": execution.trace_id,
                                "gateway_call_id": execution.payload["call_id"],
                                "tool": execution.payload["tool"],
                                "decision": execution_decision,
                                "decision_code": execution.payload.get("decision_code", default_code),
                                "enforcement_action": execution.payload.get("enforcement_action", "forward" if execution_decision == "allow" else "block"),
                                "client_id": principal.client_id,
                                "audit_session_id": session.audit_id,
                                "task_sha256": hashlib.sha256(principal.user_request.encode("utf-8")).hexdigest(),
                                "backend_sha256": hashlib.sha256(endpoint.encode("utf-8")).hexdigest(),
                                "approval_id": verified_aid,
                                "execution_status": execution.payload["execution_status"],
                            })
                    if store is not None and recorder.events:
                        if hasattr(store, "add_events"):
                            store.add_events(session.audit_id, recorder.events)
                        else:
                            for event in recorder.events:
                                store.add_event(session.audit_id, event)
                    # If dispatch raised, its finally has now persisted successfully.
                    failure_stage = 'dispatch'
                session.last_seen = time.monotonic()
            except Exception as exc:
                try:
                    logging.getLogger('traceguard.gateway.failure').error(json.dumps(
                        gateway_failure_evidence(exc, stage=failure_stage, method=method,
                                                 request_id=payload.get('id'), session_id=sid),
                        sort_keys=True))
                except Exception:
                    # Optional logging must not bypass mandatory retirement or
                    # change the content-free error returned to the client.
                    pass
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
                    release_owned_session(session)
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
