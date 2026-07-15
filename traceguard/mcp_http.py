from __future__ import annotations

import json
from time import sleep
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from traceguard.mcp_http_sse import (
    IncrementalSSEParser,
    SSEEvent,
    is_keepalive,
    json_rpc_from_event,
)
from traceguard.mcp_http_types import MCPHTTPProtocolError
from traceguard.mcp_stdio import BackendTransport, MCPStdioProxy
from traceguard.mcp_proxy import MCPGuardProxy


DEFAULT_MCP_PROTOCOL_VERSION = "2025-06-18"


class StreamableHTTPBackend(BackendTransport):
    """MCP Streamable HTTP client backend.

    This implements the request side used by the TraceGuard proxy. It supports
    JSON responses and the common SSE shape where one event contains a JSON-RPC
    payload in one or more `data:` lines.
    """

    def __init__(
        self,
        endpoint: str,
        *,
        protocol_version: str = DEFAULT_MCP_PROTOCOL_VERSION,
        timeout: float = 10.0,
        max_retries: int = 1,
        retry_backoff_seconds: float = 0.1,
    ) -> None:
        self.endpoint = endpoint
        self.protocol_version = protocol_version
        self.timeout = timeout
        self.max_retries = max(0, max_retries)
        self.retry_backoff_seconds = max(0.0, retry_backoff_seconds)
        self.session_id: str | None = None
        self.last_response_headers: dict[str, str] = {}
        self.last_request_headers: dict[str, str] = {}

    def request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        body = json.dumps(request, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": self.protocol_version,
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        self.last_request_headers = {key.lower(): value for key, value in headers.items()}
        http_request = Request(self.endpoint, data=body, headers=headers, method="POST")
        attempts = self.max_retries + 1
        for attempt in range(attempts):
            try:
                with urlopen(http_request, timeout=self.timeout) as response:
                    status = int(response.status)
                    self.last_response_headers = {key.lower(): value for key, value in response.headers.items()}
                    session_id = self.last_response_headers.get("mcp-session-id")
                    if session_id:
                        self.session_id = session_id
                    raw = response.read()
                    if status in {202, 204} or not raw:
                        return None
                    content_type = self.last_response_headers.get("content-type", "")
                    return _parse_http_mcp_payload(raw, content_type)
            except HTTPError as exc:
                if exc.code in {429, 503} and attempt + 1 < attempts:
                    _sleep_before_retry(exc.headers.get("retry-after"), self.retry_backoff_seconds)
                    continue
                payload = exc.read().decode("utf-8", errors="replace")
                raise RuntimeError(f"MCP HTTP backend returned {exc.code}: {payload}") from exc
            except URLError as exc:
                if attempt + 1 < attempts:
                    _sleep_before_retry(None, self.retry_backoff_seconds)
                    continue
                raise RuntimeError(f"MCP HTTP backend unavailable: {exc.reason}") from exc
        return None


def build_http_proxy(
    *,
    endpoint: str,
    guard: MCPGuardProxy,
    user_request: str,
    mcp_server: str,
    timeout: float = 10.0,
) -> MCPStdioProxy:
    return MCPStdioProxy(
        guard=guard,
        backend=StreamableHTTPBackend(endpoint, timeout=timeout),
        user_request=user_request,
        mcp_server=mcp_server,
    )


def _parse_http_mcp_payload(raw: bytes, content_type: str) -> dict[str, Any] | None:
    if "text/event-stream" in content_type:
        sse_payloads = _sse_json_payloads_bytes(raw)
        if not sse_payloads:
            return None
        payload = _select_json_rpc_payload(sse_payloads)
    else:
        text = raw.decode("utf-8", errors="replace")
        payload = json.loads(text)
    if not isinstance(payload, dict):
        raise ValueError("MCP HTTP response must be a JSON object.")
    return payload


def _first_sse_json_payload(text: str) -> str | None:
    payloads = _sse_json_payloads(text)
    return payloads[0] if payloads else None


def _sse_json_payloads(text: str) -> list[str]:
    if type(text) is not str:
        raise TypeError("text must be a string")
    try:
        raw = text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise MCPHTTPProtocolError(cause=type(exc)) from None
    return _sse_json_payloads_bytes(raw)


def _sse_json_payloads_bytes(
    raw: bytes,
    *,
    dispatch_trailing: bool = True,
) -> list[str]:
    parser = IncrementalSSEParser()
    events = parser.feed(raw)
    if dispatch_trailing:
        events.extend(parser.feed(b"\n\n"))
    events.extend(parser.finalize())
    return [event.data for event in events if not is_keepalive(event)]


def _select_json_rpc_payload(payloads: list[str]) -> dict[str, Any]:
    first_payload: dict[str, Any] | None = None
    for raw_payload in payloads:
        payload = json_rpc_from_event(SSEEvent(data=raw_payload))
        first_payload = first_payload or payload
        if payload.get("jsonrpc") == "2.0" or "result" in payload or "error" in payload:
            return payload
    if first_payload is None:
        raise MCPHTTPProtocolError()
    return first_payload


def _sleep_before_retry(retry_after: str | None, fallback_seconds: float) -> None:
    delay = fallback_seconds
    if retry_after:
        try:
            delay = max(0.0, float(retry_after))
        except ValueError:
            delay = fallback_seconds
    if delay:
        sleep(delay)
