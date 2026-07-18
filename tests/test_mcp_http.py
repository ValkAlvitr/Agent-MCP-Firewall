from __future__ import annotations

import json
import threading
import time
import unittest
from unittest.mock import patch

from traceguard.mcp_http import StreamableHTTPBackend
from traceguard.mcp_http_types import MCPHTTPProtocolError


class _Exchange:
    delivery_state = None

    def __init__(
        self,
        status: int,
        headers: dict[str, str],
        chunks: list[bytes] | None = None,
        *,
        peer_address: tuple[str, int] | None = ("127.0.0.1", 43210),
    ) -> None:
        self.status = status
        self.headers = headers
        self.peer_address = peer_address
        self._chunks = chunks or []

    def iter_bytes(self):
        yield from self._chunks

    def close(self) -> None:
        return


class _RecordingAdapter:
    name = "fake"

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, str]]] = []
        self._post_count = 0

    def open(self, method, _endpoint, *, headers, body, timeout):
        del timeout
        self.calls.append((method, dict(headers)))
        self._post_count += 1
        request_id = json.loads(body)["id"]
        if self._post_count == 2:
            return _Exchange(503, {"retry-after": "0"})
        return _Exchange(
            200,
            {
                "content-type": "application/json",
                "mcp-session-id": "session-test",
            },
            [json.dumps({"jsonrpc": "2.0", "id": request_id, "result": {}}).encode()],
        )

    def open_control(self, method, _endpoint, **kwargs):
        self.calls.append((method, dict(kwargs["headers"])))
        return _Exchange(405 if method == "GET" else 204, {})

    def close(self) -> None:
        return


class StreamableHTTPBearerTests(unittest.TestCase):
    def test_provider_is_called_once_per_wire_request(self) -> None:
        adapter = _RecordingAdapter()
        provider_calls = 0

        def provide_token() -> str:
            nonlocal provider_calls
            provider_calls += 1
            return "test-bearer"

        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp",
                bearer_token_provider=provide_token,
                retry_backoff_seconds=0,
            )
        try:
            backend.request(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {},
                }
            )
            deadline = time.monotonic() + 1
            while not any(method == "GET" for method, _headers in adapter.calls):
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.001)
            backend.request(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
            )
        finally:
            backend.close()

        self.assertEqual(provider_calls, len(adapter.calls))

    def test_bearer_header_is_sent_on_post_get_retry_and_delete(self) -> None:
        adapter = _RecordingAdapter()
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp",
                bearer_token_provider=lambda: "test-bearer",
                retry_backoff_seconds=0,
            )
        try:
            backend.request(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {},
                }
            )
            deadline = time.monotonic() + 1
            while not any(method == "GET" for method, _headers in adapter.calls):
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.001)
            backend.request(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
            )
        finally:
            backend.close()

        self.assertEqual(
            [headers.get("Authorization") for _method, headers in adapter.calls],
            ["Bearer test-bearer"] * len(adapter.calls),
        )
        self.assertEqual(
            [method for method, _headers in adapter.calls],
            ["POST", "GET", "POST", "POST", "DELETE"],
        )

    def test_bearer_value_is_absent_from_snapshots_and_request_diagnostics(self) -> None:
        adapter = _RecordingAdapter()
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp",
                bearer_token_provider=lambda: "test-bearer",
            )
        try:
            backend.request(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {},
                }
            )
            snapshot = backend.transport_evidence_snapshot()
            self.assertTrue(snapshot["auth_configured"])
            self.assertNotIn("test-bearer", repr(snapshot))
            self.assertNotIn("authorization", backend.last_request_headers)
            self.assertNotIn("test-bearer", repr(backend.diagnostics))
        finally:
            backend.close()

    def test_provider_failure_is_sanitized(self) -> None:
        secret = "provider-secret-value"

        def fail_provider() -> str:
            raise RuntimeError(f"failed to load {secret}")

        backend = StreamableHTTPBackend(
            "http://safe.invalid/mcp",
            bearer_token_provider=fail_provider,
        )
        try:
            with self.assertRaises(MCPHTTPProtocolError) as raised:
                backend.request(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
                )
            self.assertNotIn(secret, str(raised.exception))
            self.assertNotIn(secret, repr(raised.exception.__dict__))
            self.assertNotIn(secret, repr(backend.diagnostics))
        finally:
            backend.close()


if __name__ == "__main__":
    unittest.main()
