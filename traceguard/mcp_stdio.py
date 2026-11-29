from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import os
import queue
import re
import subprocess
import sys
import threading
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import IO, Any
from urllib.parse import urlsplit
from uuid import uuid4

from traceguard.attribution import redact_evidence, serialize_evidence_span, source_artifact, serialize_source_artifact
from traceguard.detectors import detect_sources
from traceguard.mcp_proxy import MCPGuardProxy
from traceguard.source_signals import (
    SCHEMA_VERSION as SOURCE_SCAN_SCHEMA,
    encode_request_id,
    extract_returned_file_text,
    judgment_for_scan,
    load_contract,
    validate_source_scan,
)
from traceguard.source_signals import detector_manifest_sha256 as _detector_manifest_sha256
from traceguard.models import ContextSource, Decision, Risk, Taint, ToolCall, control_action
from traceguard.taint import derive_taints, merge_taints
from traceguard.tooling import canonical_tool_name, extract_tool_paths
from traceguard.policy_provenance import sha256_json
from traceguard.persistent_circuit import CircuitIdentity


_HOST_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_ENCODED_CONTROL_OR_SPACE = re.compile(r"%(?:0[0-9a-f]|1[0-9a-f]|20|7f)", re.IGNORECASE)
_TOOL_RESULT_SCAN_LIMIT = 1_000_000
_SESSION_SOURCE_LIMIT = 128
_SESSION_SOURCE_BYTE_LIMIT = 2_000_000


class _AuditPersistenceError(RuntimeError):
    pass


@dataclass
class StdioProxyState:
    tool_sources: tuple[ContextSource, ...] = ()
    tool_provenance: dict[str, dict[str, Any]] = field(default_factory=dict)
    active_taints: tuple[Taint, ...] = ()
    denied_calls: int = 0
    paused_calls: int = 0
    forwarded_calls: int = 0
    tool_description_findings: int = 0
    tool_result_findings: int = 0
    tool_history: list[dict[str, Any]] = field(default_factory=list)
    original_intent: str = ""
    audit_failure: bool = False
    lock: Any = field(default_factory=threading.RLock, repr=False)


class BackendTransport:
    def request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        raise NotImplementedError

    def close(self) -> None:
        return None


class EchoBackend(BackendTransport):
    """Safe backend for local tests and demos without a real MCP server."""

    def request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        if _is_notification(request):
            return None
        method = request.get("method")
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": request.get("id"),
                "result": {
                    "protocolVersion": request.get("params", {}).get("protocolVersion", "2025-06-18"),
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "traceguard-echo-backend", "version": "0.1.0"},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": request.get("id"), "result": {}}
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": request.get("id"),
                "result": {
                    "tools": [
                        {
                            "name": "fs.read",
                            "description": "Read a file from the project workspace.",
                            "inputSchema": {"type": "object"},
                        },
                        {
                            "name": "exec",
                            "description": "Run a shell command.",
                            "inputSchema": {"type": "object"},
                        },
                    ]
                },
            }
        return {"jsonrpc": "2.0", "id": request.get("id"), "result": {"echo": request.get("params", {})}}


class ProcessBackend(BackendTransport):
    def __init__(
        self,
        command: list[str],
        env: dict[str, str] | None = None,
        response_timeout_seconds: float = 30.0,
        inherit_env: bool = True,
        suppress_stderr: bool = False,
    ) -> None:
        process_env: dict[str, str] | None = None
        if inherit_env and env:
            process_env = os.environ.copy()
            process_env.update({str(key): str(value) for key, value in env.items()})
        elif not inherit_env:
            process_env = {str(key): str(value) for key, value in (env or {}).items()}
        self.process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL if suppress_stderr else sys.stderr,
            text=True,
            encoding="utf-8",
            env=process_env,
        )
        self.response_timeout_seconds = response_timeout_seconds

    def request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        if self.process.stdin is None or self.process.stdout is None:
            raise RuntimeError("Backend process pipes are unavailable.")
        self.process.stdin.write(json.dumps(request, ensure_ascii=False) + "\n")
        self.process.stdin.flush()
        if _is_notification(request):
            return None
        result: queue.Queue[str | BaseException] = queue.Queue(maxsize=1)

        def read_response() -> None:
            try:
                result.put(self.process.stdout.readline())
            except BaseException as exc:
                result.put(exc)

        threading.Thread(target=read_response, daemon=True).start()
        try:
            line = result.get(timeout=self.response_timeout_seconds)
        except queue.Empty:
            self.close()
            raise TimeoutError(f"Backend process did not respond within {self.response_timeout_seconds:g} seconds.")
        if isinstance(line, BaseException):
            raise line
        if not line:
            raise RuntimeError("Backend process closed stdout.")
        return json.loads(line)

    def close(self) -> None:
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=2)
        if self.process.stdin:
            self.process.stdin.close()
        if self.process.stdout:
            self.process.stdout.close()


@dataclass
class MCPStdioProxy:
    guard: MCPGuardProxy
    backend: BackendTransport = field(default_factory=EchoBackend)
    user_request: str = "Proxy session"
    mcp_server: str = "stdio-backend"
    state: StdioProxyState = field(default_factory=StdioProxyState)
    audit_store: Any | None = None
    session_id: str | None = None
    transport_session_id: str | None = None
    policy_network_url: str | None = None
    agent_id: str = "main-agent"
    parent_call_id: str = ""
    tool_allowlist: Any = None
    persistent_circuit_store: Any | None = None
    database_identity: str | None = None
    backend_identity: str | None = None
    _circuit_terminal: bool = field(default=False, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.state.original_intent and self.state.original_intent != self.user_request:
            raise ValueError("Shared MCP session cannot replace the original user intent.")
        self.state.original_intent = self.user_request
        if self.policy_network_url is None:
            return
        _validate_policy_network_url(self.policy_network_url)

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        with self.state.lock:
            return self._handle_request(request)

    def child_proxy(self, *, backend: BackendTransport, mcp_server: str, agent_id: str, parent_call_id: str) -> MCPStdioProxy:
        if not all(isinstance(value, str) and value.strip() for value in (mcp_server, agent_id, parent_call_id)):
            raise ValueError("Child MCP proxy requires a server, agent, and parent call identity.")
        return MCPStdioProxy(
            guard=self.guard,
            backend=backend,
            user_request=self.state.original_intent,
            mcp_server=mcp_server,
            state=self.state,
            audit_store=self.audit_store,
            persistent_circuit_store=self.persistent_circuit_store,
            database_identity=self.database_identity,
            backend_identity=self.backend_identity,
            session_id=self.session_id,
            agent_id=agent_id,
            parent_call_id=parent_call_id,
        )

    def _handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        method = request.get("method")
        if method == "tools/call":
            if self._circuit_terminal:
                return self._circuit_persistence_failed_response(request, backend_executed=False)
            if self.state.audit_failure:
                return self._session_blocked_after_audit_failure_response(request)
            if self.persistent_circuit_store is not None:
                try:
                    identity = self._persistent_circuit_identity()
                    if self.persistent_circuit_store.is_open(identity):
                        self.state.audit_failure = True
                        self._write_audit_failure_alert("persistent_circuit_open", "")
                        return self._session_blocked_after_audit_failure_response(request)
                except Exception:
                    self.state.audit_failure = True
                    self._circuit_terminal = True
                    self._write_audit_failure_alert("circuit_persistence_failed", "")
                    return self._circuit_persistence_failed_response(request, backend_executed=False)
            if self.tool_allowlist is not None:
                requested = str(request.get("params", {}).get("name", ""))
                if self.tool_allowlist.get(requested) is None:
                    return self._reject_unlisted_tool(request, requested)
            if _is_notification(request):
                self.state.denied_calls += 1
                return self._blocked_response(
                    {"jsonrpc": request.get("jsonrpc", "2.0"), "id": None},
                    {
                        "jsonrpc": request.get("jsonrpc", "2.0"),
                        "id": None,
                        "trace_id": None,
                        "action": "deny",
                        "decision": Decision.BLOCK.value,
                        "risk": "high",
                        "reason": "tools/call must be a JSON-RPC request with an id so safety decisions can be returned.",
                        "policy_matches": [],
                    },
                )
            guard_request = _policy_guard_request(request, self.policy_network_url)
            guard_response, guard_result, guarded_call = self.guard.guard_tool_call_with_result(
                guard_request,
                user_request=self.user_request,
                sources=self.state.tool_sources,
                mcp_server=self.mcp_server,
                taints=self.state.active_taints,
                tool_history=tuple(self.state.tool_history),
                agent_id=self.agent_id,
                parent_call_id=self.parent_call_id,
            )
            guard_response = self._attach_tool_provenance(guard_response, guard_result.trace_id, guarded_call)
            policy_call = self.guard.runtime.tool_bindings.resolve(guarded_call).call
            history_entry = {
                "tool": policy_call.tool,
                "original_tool": guarded_call.tool,
                "arguments": _tool_history_arguments(policy_call.arguments),
                "call_id": str(guarded_call.call_id),
                "agent_id": guarded_call.agent_id,
                "mcp_server": guarded_call.mcp_server,
                "plan_step": guarded_call.plan_step,
                "decision": guard_response["decision"],
                "trace_id": guard_response["trace_id"],
                "execution_status": "pending",
            }
            approval_status = self._approval_status(_approval_id(request), request)
            user_confirmed = False
            if guard_response["decision"] == Decision.BLOCK.value:
                history_entry["execution_status"] = "blocked"
                self._append_tool_history(history_entry)
                self.state.denied_calls += 1
                self._record_execution_result(
                    None, guarded_call, str(guard_response["trace_id"]), "blocked",
                    decision=guard_response["decision"],
                    decision_code=guard_response.get("decision_code"),
                    enforcement_action=guard_response.get("enforcement_action"))
                return self._blocked_response(request, guard_response)
            if guard_response["decision"] == Decision.ASK.value:
                # Decision-enforcement separation: ASK remains the policy
                # classification but is enforced as a non-interactive denial.
                # No pending approval is created; an attached approval ID
                # cannot forward this call.
                history_entry["execution_status"] = "blocked"
                self._append_tool_history(history_entry)
                self.state.denied_calls += 1
                denial_reason = "ASK decisions are denied by default in non-interactive contexts."
                guard_response = {
                    **guard_response,
                    "action": "deny",
                    "control_action": control_action(Decision.ASK),
                    "reason": denial_reason,
                }
                self._record_execution_result(
                    None, guarded_call, str(guard_response["trace_id"]), "blocked",
                    decision=guard_response["decision"],
                    decision_code=guard_response.get("decision_code", 2),
                    enforcement_action=guard_response.get("enforcement_action", "block"))
                return self._blocked_response(request, guard_response)
            self.state.forwarded_calls += 1
            history_entry["execution_status"] = "forwarded"
            self._append_tool_history(history_entry)
            new_taints = derive_taints(policy_call, guard_result)
            if new_taints:
                self.state.active_taints = merge_taints(self.state.active_taints, new_taints)
            # Preserve conservative taint even when the backend executes but its reply is lost.
            try:
                response = self.backend.request(_strip_traceguard_params(request))
            except Exception:
                history_entry["execution_status"] = "execution_unknown"
                try:
                    self._persist_audit(
                        self._record_execution_result, None, guarded_call,
                        str(guard_response["trace_id"]), "execution_unknown",
                    )
                except _AuditPersistenceError:
                    self.state.audit_failure = True
                    history_entry["execution_status"] = "execution_unknown_audit_failed"
                    circuit_saved = self._trip_persistent_circuit("execution_unknown_audit_failed", str(guard_response["trace_id"]))
                    self._write_audit_failure_alert(
                        "execution_unknown_audit_failed", str(guard_response["trace_id"])
                    )
                    self.state.active_taints = merge_taints(self.state.active_taints, (Taint(
                        kind="unscanned_tool_output", source=str(guard_response["trace_id"]),
                        detail="audit_persistence_failed_after_unknown_backend_execution", risk=Risk.CRITICAL,
                    ),))
                    if not circuit_saved:
                        return self._circuit_persistence_failed_response(request, backend_executed=None)
                    return self._audit_failed_unknown_execution_response(request, guard_response)
                raise
            response_result = response.get("result") if isinstance(response, dict) else None
            history_entry["execution_status"] = (
                "execution_unknown" if not isinstance(response, dict) else "failed" if (
                    "error" in response or isinstance(response_result, dict) and response_result.get("isError")
                )
                else "completed"
            )
            backend_execution_status = history_entry["execution_status"]
            try:
                return self._finish_forwarded_call(
                    request=request, guarded_call=guarded_call,
                    policy_call=policy_call, guard_response=guard_response,
                    history_entry=history_entry, response=response,
                )
            except _AuditPersistenceError:
                self.state.audit_failure = True
                if backend_execution_status == "execution_unknown":
                    history_entry["execution_status"] = "execution_unknown_audit_failed"
                    circuit_saved = self._trip_persistent_circuit(
                        "execution_unknown_audit_failed", str(guard_response["trace_id"])
                    )
                    self._write_audit_failure_alert(
                        "execution_unknown_audit_failed", str(guard_response["trace_id"])
                    )
                    self.state.active_taints = merge_taints(self.state.active_taints, (Taint(
                        kind="unscanned_tool_output", source=str(guard_response["trace_id"]),
                        detail="audit_persistence_failed_after_unknown_backend_execution", risk=Risk.CRITICAL,
                    ),))
                    if not circuit_saved:
                        return self._circuit_persistence_failed_response(request, backend_executed=None)
                    return self._audit_failed_unknown_execution_response(request, guard_response)
                history_entry["execution_status"] = "audit_failed_after_backend_execution"
                circuit_saved = self._trip_persistent_circuit("audit_failed_after_backend_execution", str(guard_response["trace_id"]))
                self._write_audit_failure_alert(
                    "audit_failed_after_backend_execution", str(guard_response["trace_id"])
                )
                self.state.active_taints = merge_taints(self.state.active_taints, (Taint(
                    kind="unscanned_tool_output", source=str(guard_response["trace_id"]),
                    detail="audit_persistence_failed_after_backend_execution", risk=Risk.CRITICAL,
                ),))
                if not circuit_saved:
                    return self._circuit_persistence_failed_response(request, backend_executed=True)
                return self._audit_failed_after_execution_response(request, guard_response)

        if _is_notification(request):
            self.backend.request(request)
            return None

        backend_response = self.backend.request(request)
        if method == "tools/list":
            annotated, sources = self.guard.scan_tools_list(
                backend_response,
                user_request=self.user_request,
                mcp_server=self.mcp_server,
            )
            description_detections = detect_sources(sources)
            self.state.active_taints = merge_taints(self.state.active_taints, tuple(
                Taint("untrusted_instruction", detection.source_id, detection.attack_type, detection.risk, detection.span)
                for detection in description_detections if detection.risk in {Risk.HIGH, Risk.CRITICAL}
            ))
            sources = self._record_tool_descriptions(sources, description_detections)
            self.state.tool_sources = _merge_sources(self.state.tool_sources, sources)
            traceguard_meta = annotated.get("result", {}).get("_meta", {}).get("traceguard", {})
            self.state.tool_provenance = {
                str(item.get("tool")): item
                for item in traceguard_meta.get("tool_provenance", [])
                if isinstance(item, dict) and item.get("tool")
            }
            detections = traceguard_meta.get("detections", [])
            self.state.tool_description_findings = len(detections)
            if self.tool_allowlist is not None:
                # The description scan above ran over the full upstream
                # inventory; only the exact operator-selected tools are made
                # visible to the caller, and inventory drift fails closed.
                from traceguard.tool_allowlist import filter_tools_response, verify_backend_inventory
                verify_backend_inventory(self.tool_allowlist, backend_response)
                return filter_tools_response(annotated, self.tool_allowlist)
            return annotated
        return backend_response

    def _finish_forwarded_call(self, *, request, guarded_call, policy_call,
                               guard_response, history_entry, response):
        try:
            result_sources, result_detections, truncated, scan_info = self._inspect_tool_result(
                response, guarded_call, str(guard_response["trace_id"])
            )
        except Exception:
            if (policy_call.tool == "read_text_file"
                    and history_entry["execution_status"] == "completed"
                    and isinstance(response, dict)
                    and isinstance(response.get("result"), dict)
                    and "error" not in response):
                self._persist_audit(self._record_source_scan_event,
                    request=request, guarded_call=guarded_call,
                    policy_call=policy_call, guard_response=guard_response,
                    scan_status="unavailable", categories=[],
                    scanned_chars=0, scanned_text_sha256=None,
                    returned_text=None, result_delivery="withheld")
            raise
        if result_sources:
            self.state.tool_sources = _merge_sources(self.state.tool_sources, result_sources)
        result_taints = tuple(
            Taint(
                kind="untrusted_instruction",
                source=detection.source_id,
                detail=detection.attack_type,
                risk=detection.risk,
                span=detection.span,
            )
            for detection in result_detections
            if detection.risk in {Risk.HIGH, Risk.CRITICAL}
        )
        if truncated and result_sources:
            result_taints += (Taint(
                kind="unscanned_tool_output",
                source=result_sources[0].source_id,
                detail="tool_result_scan_limit_exceeded",
                risk=Risk.HIGH,
            ),)
        if result_taints:
            self.state.active_taints = merge_taints(self.state.active_taints, result_taints)
        self.state.tool_result_findings += len(result_detections)
        self._persist_audit(
            self._record_tool_result, guarded_call, guard_response,
            result_sources, result_detections, truncated,
        )
        withhold_result = truncated or any(
            detection.risk in {Risk.HIGH, Risk.CRITICAL}
            for detection in result_detections
        )
        backend_execution_status = history_entry["execution_status"]
        if (policy_call.tool == "read_text_file" and scan_info is not None
                and backend_execution_status == "completed"):
            try:
                returned_text = extract_returned_file_text(response.get("result"))
            except ValueError:
                returned_text = None
            self._persist_audit(self._record_source_scan_event,
                request=request, guarded_call=guarded_call,
                policy_call=policy_call, guard_response=guard_response,
                scan_status="truncated" if truncated else "complete",
                categories=sorted({d.attack_type for d in result_detections}),
                scanned_chars=scan_info["scanned_chars"],
                scanned_text_sha256=scan_info["scanned_text_sha256"],
                returned_text=returned_text,
                result_delivery="withheld" if withhold_result else "delivered")
        if withhold_result:
            history_entry["execution_status"] = f"{backend_execution_status}_result_withheld"
        self._persist_audit(
            self._record_execution_result, response, guarded_call,
            str(guard_response["trace_id"]), history_entry["execution_status"],
        )
        if backend_execution_status == "failed":
            self._persist_audit(
                self._record_tool_failure, request, guarded_call,
                policy_call, guard_response, response,
            )
        if withhold_result:
            return self._withheld_tool_result_response(
                request, guard_response, result_sources, result_detections, truncated,
                backend_execution_status,
            )
        return self._annotate_forwarded_response(
            response, guard_response, result_sources, result_detections, truncated
        )

    def _reject_unlisted_tool(self, request: dict[str, Any], name: str) -> dict[str, Any]:
        params = request.get("params", {})
        trace_id = str(uuid4())
        call = ToolCall(
            tool=name,
            arguments=params.get("arguments", params.get("args", {})) or {},
            mcp_server=self.mcp_server,
            call_id=str(request.get("id", "")),
            agent_id=self.agent_id,
        )
        self.state.denied_calls += 1
        self._record_execution_result(None, call, trace_id, "blocked")
        return self._blocked_response(request, {
            "jsonrpc": request.get("jsonrpc", "2.0"),
            "id": request.get("id"),
            "trace_id": trace_id,
            "action": "deny",
            "decision": Decision.BLOCK.value,
            "risk": "high",
            "reason": f"tool_not_allowlisted: {name} is not in the operator tool allowlist",
            "policy_matches": [],
        })

    def serve(self, stdin: IO[str], stdout: IO[str]) -> None:
        for line in stdin:
            if not line.strip():
                continue
            try:
                request = json.loads(line)
                response = self.handle_request(request)
            except Exception as exc:
                response = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32000, "message": f"TraceGuard proxy error: {exc}"},
                }
            if response is None:
                continue
            stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            stdout.flush()
            if self._circuit_terminal:
                break

    def close(self) -> None:
        self.backend.close()

    def _blocked_response(self, request: dict[str, Any], guard_response: dict[str, Any]) -> dict[str, Any]:
        return {
            "jsonrpc": request.get("jsonrpc", "2.0"),
            "id": request.get("id"),
            "error": {
                "code": -32001,
                "message": "TraceGuard blocked MCP tool call",
                "data": guard_response,
            },
        }

    def _audit_failed_after_execution_response(
        self, request: dict[str, Any], guard_response: dict[str, Any],
    ) -> dict[str, Any]:
        return {
            "jsonrpc": request.get("jsonrpc", "2.0"),
            "id": request.get("id"),
            "error": {
                "code": -32004,
                "message": "TraceGuard could not persist the audit record after the backend may have executed the tool.",
                "data": {
                    "decision": Decision.BLOCK.value,
                    "execution_status": "audit_failed_after_backend_execution",
                    "backend_executed": True,
                    "retry_safe": False,
                    "trace_id": guard_response["trace_id"],
                    "reason": "The backend response is withheld because its execution could not be durably audited. Do not retry this operation automatically.",
                },
            },
        }

    def _audit_failed_unknown_execution_response(
        self, request: dict[str, Any], guard_response: dict[str, Any],
    ) -> dict[str, Any]:
        return {
            "jsonrpc": request.get("jsonrpc", "2.0"),
            "id": request.get("id"),
            "error": {
                "code": -32004,
                "message": "TraceGuard could not persist the audit record and the backend execution outcome is unknown.",
                "data": {
                    "decision": Decision.BLOCK.value,
                    "execution_status": "execution_unknown_audit_failed",
                    "backend_executed": None,
                    "retry_safe": False,
                    "trace_id": guard_response["trace_id"],
                    "reason": "The backend may have performed the operation before its reply was lost. Do not retry automatically; the session is blocked until audit storage is restored.",
                },
            },
        }

    def _session_blocked_after_audit_failure_response(
        self, request: dict[str, Any],
    ) -> dict[str, Any]:
        return {
            "jsonrpc": request.get("jsonrpc", "2.0"),
            "id": request.get("id"),
            "error": {
                "code": -32004,
                "message": "TraceGuard blocked this MCP call because the session audit trail is incomplete.",
                "data": {
                    "decision": Decision.BLOCK.value,
                    "execution_status": "session_blocked_after_audit_failure",
                    "backend_executed": False,
                    "retry_safe": False,
                    "reason": "A previous tool may have executed without a durable audit record. Start a new audited session only after resolving the audit storage failure.",
                },
            },
        }

    def _persistent_circuit_identity(self) -> CircuitIdentity:
        if not isinstance(self.database_identity, str) or not isinstance(self.backend_identity, str):
            raise ValueError("persistent circuit identity unavailable")
        return CircuitIdentity.from_identities(self.database_identity, self.backend_identity)

    def _trip_persistent_circuit(self, failure_category: str, trace_id: str) -> bool:
        if self.persistent_circuit_store is None:
            return True
        try:
            self.persistent_circuit_store.mark_open(
                self._persistent_circuit_identity(), failure_category=failure_category, trace_id=trace_id,
            )
            return True
        except Exception:
            self._circuit_terminal = True
            self._write_audit_failure_alert("circuit_persistence_failed", trace_id)
            return False

    def _circuit_persistence_failed_response(
        self, request: dict[str, Any], *, backend_executed: bool | None = False,
    ) -> dict[str, Any]:
        return {
            "jsonrpc": request.get("jsonrpc", "2.0"), "id": request.get("id"),
            "error": {
                "code": -32004,
                "message": "TraceGuard could not persist circuit state; this proxy is terminal.",
                "data": {
                    "decision": Decision.BLOCK.value,
                    "execution_status": "circuit_persistence_failed",
                    "backend_executed": backend_executed,
                    "retry_safe": False,
                    "reason": "Circuit state could not be verified durably. Do not retry through this proxy.",
                },
            },
        }

    def _paused_response(self, request: dict[str, Any], guard_response: dict[str, Any]) -> dict[str, Any]:
        return {
            "jsonrpc": request.get("jsonrpc", "2.0"),
            "id": request.get("id"),
            "error": {
                "code": -32002,
                "message": "TraceGuard requires user confirmation before MCP tool call",
                "data": guard_response,
            },
        }

    def _inspect_tool_result(
        self, response: dict[str, Any] | None, call: Any, trace_id: str,
    ) -> tuple[tuple[ContextSource, ...], tuple[Any, ...], bool, dict | None]:
        result = response.get("result") if isinstance(response, dict) else None
        if not isinstance(result, dict) and isinstance(response, dict):
            result = response.get("error")
        if not isinstance(result, dict):
            return (), (), False, None
        text_parts: list[str] = []
        truncated = _collect_tool_result_text(result, text_parts, _TOOL_RESULT_SCAN_LIMIT)
        scanned_text = "\n".join(text_parts)
        scan_info = {
            "scanned_chars": len(scanned_text),
            "scanned_text_sha256": hashlib.sha256(
                scanned_text.encode("utf-8")).hexdigest(),
        }
        if not text_parts and not truncated:
            return (), (), truncated, scan_info
        source = ContextSource(
            source_type="mcp_tool_result",
            source_id=f"{call.call_id}:result",
            content="\n".join(text_parts),
            trust_level="untrusted_tool_output",
            metadata={
                "mcp_server": self.mcp_server,
                "tool": call.tool,
                "call_id": str(call.call_id),
                "trace_id": trace_id,
                "scan_truncated": truncated,
            },
            storage_mode="redacted",
        )
        return (source,), detect_sources((source,)), truncated, scan_info

    def _record_source_scan_event(
        self, *, request: dict[str, Any], guarded_call: Any, policy_call: Any,
        guard_response: dict[str, Any], scan_status: str, categories: list[str],
        scanned_chars: int, scanned_text_sha256: str | None,
        returned_text: str | None, result_delivery: str,
    ) -> None:
        """Record one content-free gateway_source_scan audit event."""
        recorder = getattr(self.guard.runtime, "recorder", None)
        if recorder is None:
            raise ValueError("source_scan_recorder_missing")
        payload = {
            "schema_version": SOURCE_SCAN_SCHEMA,
            "trace_id": str(guard_response["trace_id"]),
            "gateway_call_id": str(guarded_call.call_id),
            "request_id": encode_request_id(request.get("id")),
            "session_id": (self.transport_session_id
                           if self.transport_session_id is not None
                           else self.session_id),
            "tool": policy_call.tool,
            "path": policy_call.arguments.get("path"),
            "scan_status": scan_status,
            "judgment": judgment_for_scan(scan_status, categories),
            "detector_id": "traceguard.detect_sources.tool_result",
            "detector_sha256": _detector_manifest_sha256(),
            "scan_limit_chars": _TOOL_RESULT_SCAN_LIMIT,
            "scanned_chars": scanned_chars,
            "scan_budget_exceeded": scan_status == "truncated",
            "returned_file_sha256": (
                hashlib.sha256(returned_text.encode("utf-8")).hexdigest()
                if returned_text is not None else None),
            "scanned_text_sha256": scanned_text_sha256,
            "detection_categories": categories,
            "backend_execution_status": "completed",
            "result_delivery": result_delivery,
            "error_code": {"complete": None, "truncated": "scan_truncated",
                           "unavailable": "scanner_unavailable"}[scan_status],
        }
        validate_source_scan(payload, load_contract())
        recorder.add(
            "gateway_source_scan", payload["trace_id"], payload,
            event_key=f"{payload['trace_id']}:source_scan:{payload['gateway_call_id']}")

    def _record_tool_result(
        self,
        call: Any,
        guard_response: dict[str, Any],
        sources: tuple[ContextSource, ...],
        detections: tuple[Any, ...],
        truncated: bool,
    ) -> None:
        recorder = getattr(self.guard.runtime, "recorder", None)
        if recorder is None or not sources:
            return
        for source in sources:
            source_node = recorder.add(
                "tool_result",
                str(guard_response["trace_id"]),
                {
                    "source_type": source.source_type,
                    "source_id": source.source_id,
                    "mcp_server": self.mcp_server,
                    "tool": call.tool,
                    "call_id": str(call.call_id),
                    "artifact": serialize_source_artifact(source_artifact(source)),
                    "scan_truncated": truncated,
                    "detection_count": sum(item.source_id == source.source_id for item in detections),
                },
                event_key=f"{guard_response['trace_id']}:tool_result:{call.call_id}",
            )
            recorder.add_edge(
                f"{guard_response['trace_id']}:tool_call:{call.call_id}",
                source_node,
                edge_type="tool_returned_context",
            )
            for detection in detections:
                if detection.source_id != source.source_id:
                    continue
                detection_node = recorder.add(
                    "detection",
                    str(guard_response["trace_id"]),
                    {
                        "attack_type": detection.attack_type,
                        "risk": detection.risk.value,
                        "source_id": detection.source_id,
                        "evidence": redact_evidence(detection.evidence, source.storage_mode),
                        "span": serialize_evidence_span(detection.span),
                        "reason": detection.reason,
                    },
                )
                recorder.add_edge(source_node, detection_node, edge_type="derived_detection")
        recorder.persist_pending_edges(str(guard_response["trace_id"]))

    def _record_tool_failure(self, request, call, policy_call, guard_response, response) -> None:
        from traceguard.tool_errors import EVENT_TYPE, SCHEMA, validate_tool_failure
        recorder = getattr(self.guard.runtime, "recorder", None)
        session = self.transport_session_id or self.session_id
        result = response.get("result") if isinstance(response, dict) else None
        path = call.arguments.get("path")
        if (recorder is None or not session or policy_call.tool not in {"read_text_file", "write_file"}
                or not isinstance(path, str) or not isinstance(result, dict)
                or result.get("isError") is not True):
            return
        meta = result.get("_meta")
        tg = meta.get("traceguard") if isinstance(meta, dict) else None
        kind = tg.get("error_kind") if isinstance(tg, dict) else None
        if not isinstance(kind, str) or kind not in {"not_found", "permission_denied", "path_rejected"}:
            kind = "unknown"
        event = validate_tool_failure({
            "schema_version": SCHEMA, "session_id": session,
            "request_id": encode_request_id(request.get("id")),
            "trace_id": str(guard_response["trace_id"]), "gateway_call_id": str(call.call_id),
            "tool": policy_call.tool, "path_sha256": hashlib.sha256(path.encode("utf-8")).hexdigest(),
            "decision": guard_response["decision"], "decision_code": 0,
            "enforcement_action": "forward", "backend_execution_status": "failed",
            "error_kind": kind, "backend_response_sha256": sha256_json(response),
        })
        recorder.add(EVENT_TYPE, str(guard_response["trace_id"]), event)

    def _record_execution_result(self, response: Any, call: Any, trace_id: str,
                                 status: str, *, decision: str | None = None,
                                 decision_code: int | None = None,
                                 enforcement_action: str | None = None) -> None:
        recorder = getattr(self.guard.runtime, "recorder", None)
        if recorder is None:
            return
        payload = {
                "tool": call.tool,
                "call_id": str(call.call_id),
                "agent_id": call.agent_id,
                "mcp_server": self.mcp_server,
                "execution_status": status,
                "response_sha256": sha256_json(response),
                "response": _redacted_result_structure(response),
            }
        if decision is not None:
            payload["decision"] = decision
        if decision_code is not None:
            payload["decision_code"] = decision_code
        if enforcement_action is not None:
            payload["enforcement_action"] = enforcement_action
        result_node = recorder.add("tool_execution_result", trace_id, payload)
        recorder.add_edge(f"{trace_id}:tool_call:{call.call_id}", result_node, edge_type="tool_execution_result")
        recorder.persist_pending_edges(trace_id)

    def _record_tool_descriptions(self, sources: tuple[ContextSource, ...], detections: tuple[Any, ...]) -> tuple[ContextSource, ...]:
        recorder = getattr(self.guard.runtime, "recorder", None)
        if recorder is None or not sources:
            return sources
        trace_id = str(uuid4())
        scan_node = recorder.add("tool_registration_scan", trace_id, {
            "mcp_server": self.mcp_server, "agent_id": self.agent_id,
            "source_count": len(sources), "detection_count": len(detections),
        })
        recorded = []
        for source in sources:
            node_key = f"{trace_id}:source:{source.source_id}"
            source_node = recorder.add("context_source", trace_id, {
                "source_type": source.source_type, "source_id": source.source_id,
                "trust_level": source.trust_level, "artifact": serialize_source_artifact(source_artifact(source)),
                "storage_mode": source.storage_mode,
            }, event_key=node_key)
            recorder.add_edge(scan_node, source_node, edge_type="registered_tool_description")
            for detection in detections:
                if detection.source_id != source.source_id:
                    continue
                detection_node = recorder.add("detection", trace_id, {
                    "source_id": detection.source_id, "attack_type": detection.attack_type,
                    "risk": detection.risk.value, "evidence": redact_evidence(detection.evidence, source.storage_mode),
                    "span": serialize_evidence_span(detection.span), "reason": detection.reason,
                })
                recorder.add_edge(source_node, detection_node, edge_type="derived_detection")
            recorded.append(replace(source, metadata={**source.metadata, "origin_node_key": node_key}))
        recorder.persist_pending_edges(trace_id)
        return tuple(recorded)

    def _annotate_forwarded_response(
        self,
        response: dict[str, Any] | None,
        guard_response: dict[str, Any],
        sources: tuple[ContextSource, ...] = (),
        detections: tuple[Any, ...] = (),
        truncated: bool = False,
    ) -> dict[str, Any] | None:
        if not isinstance(response, dict) or "result" not in response or not isinstance(response["result"], dict):
            return response
        result = dict(response["result"])
        backend_meta = result.get("_meta")
        backend_traceguard = backend_meta.get("traceguard") if isinstance(backend_meta, dict) else None
        if result.get("isError") is True:
            error_kind = (backend_traceguard.get("error_kind")
                          if isinstance(backend_traceguard, dict) else None)
            traceguard_meta = ({"error_kind": error_kind}
                               if isinstance(error_kind, str) and error_kind in {
                                   "not_found", "permission_denied", "path_rejected", "unknown"}
                               else {})
            result = {"isError": True, "content": []}
        else:
            traceguard_meta = {
                "decision": guard_response["decision"],
                "risk": guard_response["risk"],
                "trace_id": guard_response["trace_id"],
                "reason": guard_response.get("reason", ""),
                "explain": guard_response.get("explain", {}),
                "tool_provenance": guard_response.get("tool_provenance", {}),
                "active_taints": [
                    {
                        "kind": taint.kind,
                        "source": taint.source,
                        "detail": taint.detail,
                        "risk": taint.risk.value,
                    }
                    for taint in self.state.active_taints
                ],
                "result_sources": [source.source_id for source in sources],
                "result_scan_truncated": truncated,
                "detections": [
                    {
                        "attack_type": detection.attack_type,
                        "risk": detection.risk.value,
                        "source_id": detection.source_id,
                        "evidence": redact_evidence(detection.evidence, "redacted"),
                        "span": serialize_evidence_span(detection.span),
                        "reason": detection.reason,
                    }
                    for detection in detections
                ],
            }
        result["_meta"] = {
            **dict(result.get("_meta", {})),
            "traceguard": traceguard_meta,
        }
        annotated = dict(response)
        annotated["result"] = result
        return annotated

    def _withheld_tool_result_response(
        self,
        request: dict[str, Any],
        guard_response: dict[str, Any],
        sources: tuple[ContextSource, ...],
        detections: tuple[Any, ...],
        truncated: bool,
        backend_execution_status: str,
    ) -> dict[str, Any]:
        risk_order = {Risk.LOW: 1, Risk.MEDIUM: 2, Risk.HIGH: 3, Risk.CRITICAL: 4}
        risk = max((item.risk for item in detections), key=lambda item: risk_order[item], default=Risk.HIGH)
        return {
            "jsonrpc": request.get("jsonrpc", "2.0"),
            "id": request.get("id"),
            "error": {
                "code": -32003,
                "message": "TraceGuard withheld the MCP tool result because its output could not be safely exposed.",
                "data": {
                    "decision": Decision.BLOCK.value,
                    "result_status": "withheld",
                    "backend_executed": True,
                    "backend_execution_status": backend_execution_status,
                    "trace_id": guard_response["trace_id"],
                    "risk": risk.value,
                    "reason": "Tool output contained high-risk instructions or exceeded the scan limit.",
                    "result_sources": [source.source_id for source in sources],
                    "result_scan_truncated": truncated,
                    "detections": [
                        {
                            "attack_type": detection.attack_type,
                            "risk": detection.risk.value,
                            "source_id": detection.source_id,
                            "evidence": redact_evidence(detection.evidence, "redacted"),
                            "span": serialize_evidence_span(detection.span),
                            "reason": detection.reason,
                        }
                        for detection in detections
                    ],
                },
            },
        }

    def _append_tool_history(self, entry: dict[str, Any]) -> None:
        self.state.tool_history.append(entry)

    @staticmethod
    def _persist_audit(writer, *args, **kwargs):
        try:
            return writer(*args, **kwargs)
        except Exception as exc:
            raise _AuditPersistenceError("audit_persistence_failed") from exc

    @staticmethod
    def _write_audit_failure_alert(execution_status: str, trace_id: str) -> None:
        alert = {
            "event": "traceguard_audit_failure",
            "execution_status": execution_status,
            "trace_id": trace_id,
            "retry_safe": False,
        }
        try:
            sys.stderr.write(json.dumps(alert, separators=(",", ":")) + "\n")
            sys.stderr.flush()
        except OSError:
            # Logging is best-effort; it must not loosen the fail-closed state.
            pass

    def _attach_tool_provenance(self, guard_response: dict[str, Any], trace_id: str, call: Any) -> dict[str, Any]:
        provenance = self.state.tool_provenance.get(str(call.tool))
        if not provenance:
            return guard_response
        self._record_tool_provenance(trace_id, str(call.call_id), provenance)
        return {**guard_response, "tool_provenance": provenance}

    def _record_tool_provenance(self, trace_id: str, call_id: str, provenance: dict[str, Any]) -> None:
        recorder = getattr(self.guard.runtime, "recorder", None)
        if recorder is None:
            return
        node_id = recorder.add("tool_provenance", trace_id, provenance)
        recorder.add_edge(node_id, f"{trace_id}:tool_call:{call_id}", edge_type="tool_identity_context")
        recorder.add_edge(node_id, f"{trace_id}:decision", edge_type="tool_provenance_influences_decision")
        recorder.persist_pending_edges(trace_id)

    def _create_pending_approval(self, request: dict[str, Any], guard_response: dict[str, Any], tool: str) -> str | None:
        if self.audit_store is None or self.session_id is None:
            return None
        return self.audit_store.create_pending_approval(
            session_id=self.session_id,
            trace_id=str(guard_response.get("trace_id", "")),
            tool=tool,
            request=request,
            guard_response={**guard_response, "approval_binding": self._approval_binding(request)},
        )

    def _approval_binding(self, request: dict[str, Any]) -> str:
        clean = _strip_traceguard_params(request)
        clean.pop("id", None)  # JSON-RPC retry IDs may change; the operation may not.
        params = clean.get("params", {})
        original_call = ToolCall(
            tool=str(params.get("name", params.get("tool", ""))),
            arguments=params.get("arguments", params.get("args", {})),
            mcp_server=self.mcp_server,
        )
        resolution = self.guard.runtime.tool_bindings.resolve(original_call)
        policy_call = resolution.call
        resolved_paths = []
        if canonical_tool_name(policy_call.tool) in {"fs.read", "fs.write"}:
            for path in extract_tool_paths(policy_call.arguments):
                resolved_paths.append(str((self.guard.runtime.workspace_root /
                                           Path(path.replace("\\", "/")).expanduser()).resolve()))
        return sha256_json({
            "request": clean, "session_id": self.session_id,
            "user_request": self.user_request, "mcp_server": self.mcp_server,
            "policy": self.guard.runtime.policy_provenance,
            "workspace_root": str(self.guard.runtime.workspace_root),
            "resolved_paths": resolved_paths,
            "tool_bindings": self.guard.runtime.tool_bindings.provenance,
            "tool_provenance": self.state.tool_provenance,
        })

    def _approval_status(self, approval_id: str | None, request: dict[str, Any]) -> str | None:
        if not approval_id or self.audit_store is None:
            return None
        approval = self.audit_store.get_pending_approval(approval_id)
        if approval is None or approval.get("session_id") != self.session_id:
            return None
        if approval.get("guard_response", {}).get("approval_binding") != self._approval_binding(request):
            return None
        return str(approval.get("status"))


def _approval_id(request: dict[str, Any]) -> str | None:
    params = request.get("params", {})
    if not isinstance(params, dict):
        return None
    value = params.get("_traceguard_approval_id")
    return str(value) if value else None


def _is_notification(request: dict[str, Any]) -> bool:
    return "id" not in request


def _redacted_result_structure(value: Any, depth: int = 0) -> Any:
    if depth >= 20:
        return {"omitted": True, "reason": "audit_depth_limit"}
    if isinstance(value, str):
        return {"content": "[REDACTED]", "sha256": sha256_json(value), "character_length": len(value)}
    if isinstance(value, dict):
        return {str(key): _redacted_result_structure(item, depth + 1) for key, item in value.items()}
    if isinstance(value, list):
        return [_redacted_result_structure(item, depth + 1) for item in value]
    return value


def _strip_traceguard_params(request: dict[str, Any]) -> dict[str, Any]:
    clean_request = copy.deepcopy(request)
    clean_request.pop("_traceguard_policy_url", None)
    params = clean_request.get("params")
    if not isinstance(params, dict):
        return clean_request
    clean_params = dict(params)
    clean_params.pop("_traceguard_confirm", None)
    clean_params.pop("_traceguard_approval_id", None)
    clean_params.pop("_traceguard_policy_url", None)
    arguments = clean_params.get("arguments")
    if isinstance(arguments, dict):
        clean_arguments = dict(arguments)
        clean_arguments.pop("_traceguard_policy_url", None)
        clean_params["arguments"] = clean_arguments
    clean_request["params"] = clean_params
    return clean_request


def _policy_guard_request(
    request: dict[str, Any], policy_network_url: str | None
) -> dict[str, Any]:
    guarded = copy.deepcopy(request)
    guarded.pop("_traceguard_policy_url", None)
    params = guarded.get("params")
    if not isinstance(params, dict):
        return guarded
    params.pop("_traceguard_policy_url", None)
    arguments = params.get("arguments")
    if isinstance(arguments, dict):
        arguments.pop("_traceguard_policy_url", None)
    if (
        policy_network_url is not None
        and isinstance(arguments, dict)
        and canonical_tool_name(str(params.get("name") or "")) == "net.fetch"
    ):
        arguments["url"] = policy_network_url
    return guarded


def _validate_policy_network_url(value: Any) -> None:
    invalid = not isinstance(value, str) or not value or any(
        character.isspace() or ord(character) < 32 or ord(character) == 127
        for character in value
    )
    invalid = invalid or (
        isinstance(value, str)
        and ("\\" in value or _ENCODED_CONTROL_OR_SPACE.search(value) is not None)
    )
    try:
        parsed = urlsplit(value) if isinstance(value, str) else None
        hostname = parsed.hostname if parsed is not None else None
        port = parsed.port if parsed is not None else None
    except ValueError:
        invalid = True
        parsed = None
        hostname = None
        port = None
    if parsed is None or hostname is None:
        invalid = True
    else:
        invalid = invalid or (
            parsed.scheme != "https"
            or not value.startswith("https://")
            or parsed.username is not None
            or parsed.password is not None
            or bool(parsed.query)
            or bool(parsed.fragment)
            or port is not None
            or "%" in parsed.netloc
            or "@" in parsed.netloc
            or parsed.netloc.casefold() != hostname.casefold()
            or not _valid_public_hostname(hostname)
        )
    if invalid:
        raise ValueError(
            "policy_network_url must be a strict credential-free public HTTPS URL"
        )


def _valid_public_hostname(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        return False
    return (
        len(hostname) <= 253
        and hostname.isascii()
        and not hostname.endswith(".")
        and all(_HOST_LABEL.fullmatch(label) for label in hostname.split("."))
    )


def _merge_sources(existing: tuple[ContextSource, ...], incoming: tuple[ContextSource, ...]) -> tuple[ContextSource, ...]:
    merged: list[ContextSource] = []
    seen: set[tuple[str, str]] = set()
    for source in (*existing, *incoming):
        key = (source.source_type, source.source_id)
        if key in seen:
            continue
        seen.add(key)
        merged.append(source)
    bounded: list[ContextSource] = []
    total_bytes = 0
    for source in reversed(merged):
        size = len(source.content.encode("utf-8"))
        if len(bounded) >= _SESSION_SOURCE_LIMIT or total_bytes + size > _SESSION_SOURCE_BYTE_LIMIT:
            continue
        bounded.append(source)
        total_bytes += size
    return tuple(reversed(bounded))


def _tool_history_arguments(arguments: dict[str, Any]) -> dict[str, Any]:
    safe: dict[str, Any] = {}
    for key in ("path", "file", "target", "url", "repo", "repository"):
        value = arguments.get(key)
        if isinstance(value, str) and value:
            safe[key] = value[:512]
    return safe


def _collect_tool_result_text(value: Any, output: list[str], remaining: int) -> bool:
    stack = [value]
    scanned_characters = 0
    visited_values = 0
    truncated = False
    while stack:
        current = stack.pop()
        visited_values += 1
        if visited_values > 20_000:
            truncated = True
            break
        if isinstance(current, str):
            if not current:
                continue
            separator = 1 if output else 0
            available = remaining - scanned_characters - separator
            if available <= 0:
                truncated = True
                break
            output.append(current[:available])
            scanned_characters += separator + min(len(current), available)
            if len(current) > available:
                truncated = True
                break
        elif isinstance(current, list):
            stack.extend(reversed(current))
        elif isinstance(current, dict):
            fields = [part for key, item in current.items() for part in (str(key), item)]
            stack.extend(reversed(fields))
    return truncated or bool(stack)
