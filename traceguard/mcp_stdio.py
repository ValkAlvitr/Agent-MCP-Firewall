from __future__ import annotations

import copy
import ipaddress
import json
import os
import queue
import re
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any
from urllib.parse import urlsplit

from traceguard.mcp_proxy import MCPGuardProxy
from traceguard.models import ContextSource, Decision, Taint
from traceguard.taint import derive_taints, merge_taints
from traceguard.tooling import canonical_tool_name, extract_tool_paths
from traceguard.policy_provenance import sha256_json


_HOST_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_ENCODED_CONTROL_OR_SPACE = re.compile(r"%(?:0[0-9a-f]|1[0-9a-f]|20|7f)", re.IGNORECASE)


@dataclass
class StdioProxyState:
    tool_sources: tuple[ContextSource, ...] = ()
    tool_provenance: dict[str, dict[str, Any]] = field(default_factory=dict)
    active_taints: tuple[Taint, ...] = ()
    denied_calls: int = 0
    paused_calls: int = 0
    forwarded_calls: int = 0
    tool_description_findings: int = 0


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
    policy_network_url: str | None = None

    def __post_init__(self) -> None:
        if self.policy_network_url is None:
            return
        _validate_policy_network_url(self.policy_network_url)

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        method = request.get("method")
        if method == "tools/call":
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
            )
            guard_response = self._attach_tool_provenance(guard_response, guard_result.trace_id, guarded_call)
            approval_status = self._approval_status(_approval_id(request), request)
            user_confirmed = False
            if approval_status == "denied" and guard_response["decision"] == Decision.ASK.value:
                self.state.denied_calls += 1
                denied = {**guard_response, "decision": Decision.BLOCK.value, "action": "deny", "reason": "Pending approval was denied."}
                return self._blocked_response(request, denied)
            if guard_response["decision"] == Decision.BLOCK.value:
                self.state.denied_calls += 1
                return self._blocked_response(request, guard_response)
            if guard_response["decision"] == Decision.ASK.value and approval_status == "approved":
                user_confirmed = self.audit_store.consume_pending_approval(
                    _approval_id(request), session_id=self.session_id,
                )
            if guard_response["decision"] == Decision.ASK.value and not user_confirmed:
                self.state.paused_calls += 1
                approval_id = _approval_id(request)
                if approval_id is None or approval_status != "pending":
                    approval_id = self._create_pending_approval(request, guard_response, guarded_call.tool)
                if approval_id:
                    guard_response = {**guard_response, "approval_id": approval_id}
                return self._paused_response(request, guard_response)
            self.state.forwarded_calls += 1
            new_taints = derive_taints(guarded_call, guard_result)
            if new_taints:
                self.state.active_taints = merge_taints(self.state.active_taints, new_taints)
            # Preserve conservative taint even when the backend executes but its reply is lost.
            response = self.backend.request(_strip_traceguard_params(request))
            return self._annotate_forwarded_response(response, guard_response)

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
            self.state.tool_sources = _merge_sources(self.state.tool_sources, sources)
            traceguard_meta = annotated.get("result", {}).get("_meta", {}).get("traceguard", {})
            self.state.tool_provenance = {
                str(item.get("tool")): item
                for item in traceguard_meta.get("tool_provenance", [])
                if isinstance(item, dict) and item.get("tool")
            }
            detections = traceguard_meta.get("detections", [])
            self.state.tool_description_findings = len(detections)
            return annotated
        return backend_response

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

    def _annotate_forwarded_response(self, response: dict[str, Any], guard_response: dict[str, Any]) -> dict[str, Any]:
        if "result" not in response or not isinstance(response["result"], dict):
            return response
        result = dict(response["result"])
        result["_meta"] = {
            **dict(result.get("_meta", {})),
            "traceguard": {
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
            },
        }
        annotated = dict(response)
        annotated["result"] = result
        return annotated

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
        resolved_paths = []
        if canonical_tool_name(str(params.get("name", params.get("tool", "")))) in {"fs.read", "fs.write"}:
            for path in extract_tool_paths(params.get("arguments", params.get("args", {}))):
                resolved_paths.append(str((self.guard.runtime.workspace_root / Path(path.replace("\\", "/")).expanduser()).resolve()))
        return sha256_json({
            "request": clean, "session_id": self.session_id,
            "user_request": self.user_request, "mcp_server": self.mcp_server,
            "policy": self.guard.runtime.policy_provenance,
            "workspace_root": str(self.guard.runtime.workspace_root),
            "resolved_paths": resolved_paths,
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
    return tuple(merged)
