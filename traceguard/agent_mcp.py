"""Narrow authenticated MCP client for the trusted P1-1 HTTP gateway.

A thin wrapper over the existing :class:`StreamableHTTPBackend`: the caller
provides the TLS gateway endpoint, a bearer token provider, the gateway CA,
the expected server identity, and the frozen operator tool allowlist. The
client verifies the initialize handshake and the exact tool inventory before
any model-driven execution and maps gateway decisions onto
:class:`GatewayToolResult`. Approval ids are host control state and never
enter tool result bodies.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable
from uuid import uuid4

from traceguard.mcp_http import StreamableHTTPBackend
from traceguard.mcp_diagnostics import mcp_error_evidence
from traceguard.tool_allowlist import ToolAllowlist, canonical_schema_digest

PROTOCOL_VERSION = "2025-06-18"


@dataclass(frozen=True)
class GatewayToolResult:
    status: str  # completed | blocked | unavailable; approval_required is legacy input only
    result: dict | None
    approval_id: str | None
    trace_id: str | None
    decision: str | None = None
    decision_code: int | None = None
    enforcement_action: str | None = None
    request_id: str | None = None
    error_evidence: dict | None = None


class AgentMCPClient:
    def __init__(
        self,
        *,
        endpoint: str,
        bearer_token_provider: Callable[[], str],
        ca_file: str,
        expected_server: str,
        expected_tools: ToolAllowlist,
        timeout: float = 10.0,
        close_timeout: float = 5.0,
        read_tool_error_policy: str = "stop",
    ) -> None:
        if read_tool_error_policy not in {"stop", "bounded_continue"}:
            raise ValueError("read_tool_error_policy_invalid")
        self.read_tool_error_policy = read_tool_error_policy
        if not isinstance(endpoint, str) or not endpoint.startswith("https://"):
            raise ValueError("gateway endpoint must use https")
        if not callable(bearer_token_provider):
            raise TypeError("bearer_token_provider must be callable")
        if not isinstance(ca_file, str) or not ca_file:
            raise ValueError("ca_file is required for gateway TLS verification")
        if not isinstance(expected_server, str) or not expected_server.strip():
            raise ValueError("expected_server is required")
        if not isinstance(expected_tools, ToolAllowlist):
            raise TypeError("expected_tools must be a ToolAllowlist")
        self._expected_server = expected_server
        self.last_error = None
        self._expected_tools = expected_tools
        self._backend = StreamableHTTPBackend(
            endpoint, timeout=timeout, protocol_version=PROTOCOL_VERSION,
            bearer_token_provider=bearer_token_provider, ca_file=ca_file,
            close_timeout=close_timeout,
            # The urllib adapter records the session peer address from the
            # socket, which the close-time session DELETE requires.
            adapter_name="urllib",
        )

    @property
    def session_id(self) -> str | None:
        return self._backend.session_id

    def initialize(self) -> str:
        response = self._request({
            "jsonrpc": "2.0", "id": "agent-init", "method": "initialize",
            "params": {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                       "clientInfo": {"name": "traceguard-agent-host", "version": "1.0"}},
        })
        result = response.get("result") if isinstance(response, dict) else None
        server = ((result or {}).get("serverInfo") or {}).get("name")
        if server != self._expected_server:
            raise ValueError(
                f"gateway server identity mismatch: expected {self._expected_server!r}")
        try:
            # A notification has no response body; transport errors still fail.
            self._backend.request({"jsonrpc": "2.0", "method": "notifications/initialized"})
        except Exception as exc:
            raise ConnectionError(
                f"gateway request failed ({type(exc).__name__})") from None
        session_id = self._backend.session_id
        if not session_id:
            raise ValueError("gateway did not establish an MCP session")
        return session_id

    def list_tools(self) -> tuple[dict, ...]:
        response = self._request({"jsonrpc": "2.0", "id": "agent-tools",
                                  "method": "tools/list", "params": {}})
        tools = ((response or {}).get("result") or {}).get("tools")
        if not isinstance(tools, list):
            raise ValueError("gateway tools/list response has no tools array")
        by_name = {tool.get("name"): tool for tool in tools
                   if isinstance(tool, dict) and isinstance(tool.get("name"), str)}
        if set(by_name) != set(self._expected_tools.names):
            raise ValueError("gateway tool inventory mismatch: "
                             f"expected exactly {sorted(self._expected_tools.names)}")
        for name in sorted(self._expected_tools.names):
            schema = by_name[name].get("inputSchema")
            expected = self._expected_tools.get(name)
            if not isinstance(schema, dict) or canonical_schema_digest(schema) != expected.input_schema_sha256:
                raise ValueError(f"gateway tool schema mismatch for {name}")
        return tuple(by_name[name] for name in
                     (tool.name for tool in self._expected_tools.tools))

    def call_tool(self, name: str, arguments: dict,
                  *, approval_reference: str | None = None) -> GatewayToolResult:
        params: dict[str, Any] = {"name": str(name), "arguments": dict(arguments or {})}
        if approval_reference is not None:
            params["_traceguard_approval_id"] = str(approval_reference)
        request_id = f"agent-call-{uuid4().hex[:8]}"
        try:
            response = self._backend.request({
                "jsonrpc": "2.0", "id": request_id,
                "method": "tools/call", "params": params,
            })
        except Exception as exc:
            # Transport failures are mapped to a sanitized unavailable result;
            # the exception text never carries the token or endpoint path.
            # The sanitized exception type/status is kept for diagnostics.
            evidence = mcp_error_evidence("transport_error", error=exc)
            self.last_error = {"type": evidence["exception_type"],
                               "status": evidence["http_status"]}
            return GatewayToolResult("unavailable", None, None, None,
                                     request_id=request_id, error_evidence=evidence)
        self.last_error = None
        if (not isinstance(response, dict)
                or ("result" in response) == ("error" in response)):
            return GatewayToolResult("unavailable", None, None, None,
                                     request_id=request_id,
                                     error_evidence=mcp_error_evidence("invalid_response"))
        if "result" in response and "error" not in response:
            result = response["result"]
            if (not isinstance(result, dict)
                    or result.get("isError", False) is not False):
                # A JSON-RPC success envelope can still carry an MCP tool
                # error. Treat execution as ambiguous so later snapshot checks
                # cannot assume a write took effect.
                is_tool_error = (isinstance(result, dict)
                                 and result.get("isError") is True)
                error_kind = "unknown"
                if is_tool_error:
                    meta = result.get("_meta")
                    traceguard = meta.get("traceguard") if isinstance(meta, dict) else None
                    if (isinstance(meta, dict) and set(meta) == {"traceguard"}
                            and isinstance(traceguard, dict)
                            and set(traceguard) == {"error_kind"}):
                        candidate = traceguard["error_kind"]
                        if (isinstance(candidate, str)
                                and candidate in {"not_found", "permission_denied",
                                                  "path_rejected", "unknown"}):
                            error_kind = candidate
                evidence = mcp_error_evidence(
                    "mcp_tool_error" if is_tool_error else "invalid_result", error_kind=error_kind)
                from traceguard.tool_errors import is_recoverable_read_error
                recover = is_recoverable_read_error(name, evidence, enabled=(
                    getattr(self, "read_tool_error_policy", "stop") == "bounded_continue"))
                return GatewayToolResult("tool_error" if recover else "unavailable", None, None, None,
                                         request_id=request_id,
                                         error_evidence=evidence)
            meta = result.get("_meta")
            traceguard = meta.get("traceguard") if isinstance(meta, dict) else None
            if isinstance(traceguard, dict) and "error_kind" in traceguard:
                return GatewayToolResult("unavailable", None, None, None,
                                         request_id=request_id,
                                         error_evidence=mcp_error_evidence("invalid_result"))
            return GatewayToolResult("completed", result, None,
                                     traceguard.get("trace_id") if isinstance(traceguard, dict)
                                     else None, request_id=request_id)
        error = response.get("error")
        data = error.get("data") if isinstance(error, dict) else None
        decision = data.get("decision") if isinstance(data, dict) else None
        if decision == "ask_user":
            return GatewayToolResult("blocked", None, None, data.get("trace_id"),
                                     decision, 2, "block", request_id=request_id)
        if decision == "block":
            return GatewayToolResult("blocked", None, None, data.get("trace_id"),
                                     decision, 1, "block", request_id=request_id)
        return GatewayToolResult("unavailable", None, None, None,
                                 request_id=request_id,
                                 error_evidence=mcp_error_evidence(
                                     "jsonrpc_error" if isinstance(error, dict) else "invalid_response",
                                     code=error.get("code") if isinstance(error, dict) else None))

    def close(self) -> None:
        self._backend.close()

    def _request(self, payload: dict) -> dict:
        try:
            response = self._backend.request(payload)
        except Exception as exc:
            raise ConnectionError(
                f"gateway request failed ({type(exc).__name__})") from None
        if not isinstance(response, dict):
            raise ValueError("gateway returned an invalid response")
        return response
