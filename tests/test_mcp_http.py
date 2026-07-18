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


class _SessionRecoveryAdapter:
    name = "fake"

    def __init__(self, expired_status: int) -> None:
        self.calls: list[tuple[str, dict[str, str], str | None]] = []
        self._expired_status = expired_status
        self._initialize_count = 0
        self._expired = False

    def open(self, method, _endpoint, *, headers, body, timeout):
        del timeout
        self.calls.append((method, dict(headers), body))
        payload = json.loads(body)
        if payload["method"] == "initialize":
            self._initialize_count += 1
            return _Exchange(
                200,
                {
                    "content-type": "application/json",
                    "mcp-session-id": f"session-{self._initialize_count}",
                },
                [json.dumps({"jsonrpc": "2.0", "id": payload["id"], "result": {}}).encode()],
            )
        if not self._expired:
            self._expired = True
            return _Exchange(self._expired_status, {})
        return _Exchange(
            200,
            {"content-type": "application/json"},
            [json.dumps({"jsonrpc": "2.0", "id": payload["id"], "result": {}}).encode()],
        )

    def open_control(self, method, _endpoint, **kwargs):
        self.calls.append((method, dict(kwargs["headers"]), None))
        return _Exchange(405 if method == "GET" else 204, {})

    def close(self) -> None:
        return


class _SSEReconnectAdapter:
    name = "fake"

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, str]]] = []
        self._get_count = 0

    def open(self, method, _endpoint, *, headers, body, timeout):
        del timeout
        self.calls.append((method, dict(headers)))
        request_id = json.loads(body)["id"]
        return _Exchange(
            200,
            {
                "content-type": "application/json",
                "mcp-session-id": "session-test",
            },
            [json.dumps({"jsonrpc": "2.0", "id": request_id, "result": {}}).encode()],
        )

    def open_control(self, method, _endpoint, **kwargs):
        headers = dict(kwargs["headers"])
        self.calls.append((method, headers))
        if method == "DELETE":
            return _Exchange(204, {})
        self._get_count += 1
        if self._get_count == 1:
            return _Exchange(
                200,
                {"content-type": "text/event-stream"},
                [b"id: event-1\ndata:\n\n"],
            )
        return _Exchange(405, {})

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

    def test_bearer_header_survives_session_recovery_posts(self) -> None:
        for expired_status in (404, 410):
            with self.subTest(expired_status=expired_status):
                adapter = _SessionRecoveryAdapter(expired_status)
                with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
                    backend = StreamableHTTPBackend(
                        "http://safe.invalid/mcp",
                        bearer_token_provider=lambda: "recovery-bearer",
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
                    response = backend.request(
                        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
                    )
                    self.assertEqual(response["id"], 2)
                finally:
                    backend.close()

                post_calls = [call for call in adapter.calls if call[0] == "POST"]
                self.assertEqual(
                    [json.loads(body)["method"] for _method, _headers, body in post_calls],
                    ["initialize", "tools/list", "initialize", "tools/list"],
                )
                self.assertTrue(
                    all(headers.get("Authorization") == "Bearer recovery-bearer" for _, headers, _ in post_calls)
                )

    def test_bearer_header_survives_sse_reconnect_with_resume_cursor(self) -> None:
        adapter = _SSEReconnectAdapter()
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp",
                bearer_token_provider=lambda: "resume-bearer",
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
            while sum(method == "GET" for method, _headers in adapter.calls) < 2:
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.001)
        finally:
            backend.close()

        get_calls = [headers for method, headers in adapter.calls if method == "GET"]
        self.assertEqual(len(get_calls), 2)
        self.assertNotIn("Last-Event-ID", get_calls[0])
        self.assertEqual(get_calls[1]["Last-Event-ID"], "event-1")
        self.assertEqual(
            [headers.get("Authorization") for headers in get_calls],
            ["Bearer resume-bearer", "Bearer resume-bearer"],
        )

    def test_invalid_provider_returns_are_sanitized(self) -> None:
        invalid_values = (
            "",
            123,
            " leading",
            "trailing ",
            "embedded\rreturn",
            "embedded\nnewline",
            "embedded\x00nul",
        )
        for value in invalid_values:
            with self.subTest(value_type=type(value).__name__, value_length=len(str(value))):
                backend = StreamableHTTPBackend(
                    "http://safe.invalid/mcp",
                    bearer_token_provider=lambda value=value: value,
                )
                try:
                    with self.assertRaises(MCPHTTPProtocolError) as raised:
                        backend.request(
                            {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
                        )
                    failure = f"{raised.exception!s} {raised.exception.__dict__!r} {backend.diagnostics!r}"
                    if value:
                        self.assertNotIn(str(value), failure)
                    self.assertNotIn("authorization", failure.lower())
                finally:
                    backend.close()


if __name__ == "__main__":
    unittest.main()
