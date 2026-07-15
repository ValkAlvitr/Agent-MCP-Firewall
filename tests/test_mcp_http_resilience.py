from __future__ import annotations

import threading
import time
import unittest

from demo.mock_resilient_http_mcp_server import ResilientHTTPTestServer
from traceguard.mcp_http import StreamableHTTPBackend
from traceguard.mcp_http_types import BackendClosedError, MCPHTTPProtocolError


def _initialize(backend: StreamableHTTPBackend, request_id: int = 1):
    return backend.request(
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "tests", "version": "1"},
            },
        }
    )


class StreamableHTTPResilienceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server_context = ResilientHTTPTestServer()
        self.server = self.server_context.__enter__()

    def tearDown(self) -> None:
        self.server_context.__exit__(None, None, None)

    def _backend(self, profile: str, adapter_name: str, **kwargs) -> StreamableHTTPBackend:
        return StreamableHTTPBackend(
            self.server.endpoint(profile),
            adapter_name=adapter_name,
            timeout=0.8,
            listener_join_timeout=0.4,
            close_timeout=0.4,
            **kwargs,
        )

    def test_json_session_headers_notification_and_close(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                backend = self._backend("json", adapter_name)
                try:
                    initialized = _initialize(backend)
                    self.assertEqual(initialized["result"]["serverInfo"]["version"], "0.2.0")
                    session_id = backend.session_id
                    self.assertTrue(session_id.startswith("session-"))
                    self.assertIsNone(
                        backend.request({"jsonrpc": "2.0", "method": "notifications/initialized"})
                    )
                    tools = backend.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                    self.assertEqual(tools["result"]["tools"][0]["name"], "echo")
                    post = self.server.wait_for_method("POST")[-1]
                    self.assertEqual(post["headers"]["mcp-session-id"], session_id)
                    self.assertEqual(post["headers"]["mcp-protocol-version"], "2025-06-18")
                finally:
                    backend.close()

    def test_accepted_post_is_completed_by_get_sse(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                backend = self._backend("stream", adapter_name)
                try:
                    _initialize(backend)
                    session_id = backend.session_id
                    tools = backend.request({"jsonrpc": "2.0", "id": "call-7", "method": "tools/list"})
                    self.assertEqual(tools["id"], "call-7")
                    get = self.server.wait_for_method("GET")[-1]
                    self.assertEqual(get["headers"]["mcp-session-id"], backend.session_id)
                    self.assertEqual(get["headers"]["accept"], "text/event-stream")
                finally:
                    backend.close()
                deletes = self.server.wait_for_method("DELETE")
                self.assertEqual(deletes[-1]["headers"]["mcp-session-id"], session_id)

    def test_finite_post_sse(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                backend = self._backend("post-sse", adapter_name)
                try:
                    initialized = _initialize(backend)
                    self.assertEqual(initialized["id"], 1)
                finally:
                    backend.close()

    def test_fragmented_utf8_get_event(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                backend = self._backend("fragmented", adapter_name)
                try:
                    _initialize(backend)
                    tools = backend.request({"jsonrpc": "2.0", "id": 8, "method": "tools/list"})
                    self.assertIn("你好", tools["result"]["tools"][0]["description"])
                finally:
                    backend.close()

    def test_get_unsupported_keeps_json_post_and_id_wait_uses_request_deadline(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                backend = self._backend("get-unsupported", adapter_name)
                try:
                    _initialize(backend)
                    self.server.wait_for_method("GET")
                    deadline = time.monotonic() + 1
                    while backend.listener_status == "starting" and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertEqual(backend.listener_status, "unsupported")
                    tools = backend.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                    self.assertEqual(tools["id"], 2)
                    started = time.monotonic()
                    with self.assertRaises(TimeoutError) as caught:
                        backend.request({"jsonrpc": "2.0", "id": 3, "method": "wait"})
                    self.assertLess(time.monotonic() - started, 1.2)
                    self.assertNotIn(self.server.endpoint("get-unsupported"), str(caught.exception))
                finally:
                    backend.close()

    def test_wrong_response_id_is_terminal_and_future_requests_fail_closed(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                backend = self._backend("wrong-id", adapter_name)
                try:
                    _initialize(backend)
                    with self.assertRaises(MCPHTTPProtocolError):
                        backend.request({"jsonrpc": "2.0", "id": "call-1", "method": "tools/list"})
                    self.assertEqual(backend.listener_status, "terminal")
                    self.assertIsInstance(backend.terminal_error, MCPHTTPProtocolError)
                    post_count = len(self.server.wait_for_method("POST"))
                    with self.assertRaises(MCPHTTPProtocolError):
                        backend.request({"jsonrpc": "2.0", "id": "call-2", "method": "tools/list"})
                    self.assertEqual(len(self.server.wait_for_method("POST")), post_count)
                finally:
                    backend.close()

    def test_changed_session_replaces_listener_generation(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                backend = self._backend("stream", adapter_name)
                try:
                    previous_get_count = sum(
                        record["method"] == "GET" for record in self.server.records
                    )
                    _initialize(backend, 1)
                    first_session = backend.session_id
                    first_generation = backend.diagnostics["listener_generation"]
                    _initialize(backend, 2)
                    second_session = backend.session_id
                    self.assertNotEqual(first_session, second_session)
                    self.assertGreater(backend.diagnostics["listener_generation"], first_generation)
                    gets = self.server.wait_for_method("GET", count=previous_get_count + 2)
                    self.assertEqual(
                        [record["headers"]["mcp-session-id"] for record in gets[-2:]],
                        [first_session, second_session],
                    )
                    tools = backend.request({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
                    self.assertEqual(tools["id"], 3)
                finally:
                    backend.close()

    def test_diagnostics_and_header_snapshots_are_safe_copies(self) -> None:
        backend = self._backend("json", "urllib")
        try:
            _initialize(backend)
            request_headers = backend.last_request_headers
            response_headers = backend.last_response_headers
            diagnostics = backend.diagnostics
            request_headers["authorization"] = "secret"
            response_headers["set-cookie"] = "secret"
            diagnostics["session_id"] = "secret"
            self.assertNotIn("authorization", backend.last_request_headers)
            self.assertNotIn("set-cookie", backend.last_response_headers)
            self.assertNotIn("session_id", backend.diagnostics)
            self.assertNotIn(backend.session_id, repr(backend.diagnostics))
            self.assertEqual(backend.last_request_headers["content-type"], "application/json")
            self.assertIn("content-type", backend.last_response_headers)
        finally:
            backend.close()

    def test_constructor_jsonrpc_and_closed_validation_is_safe(self) -> None:
        invalid_options = [
            {"timeout": True},
            {"timeout": 0},
            {"max_retries": True},
            {"max_retries": -1},
            {"max_retries": 101},
            {"event_queue_capacity": 0},
            {"event_queue_capacity": 1_000_001},
            {"max_event_bytes": False},
            {"listener_join_timeout": 0},
        ]
        for options in invalid_options:
            with self.subTest(options=options), self.assertRaises((TypeError, ValueError)):
                StreamableHTTPBackend(self.server.endpoint("json"), **options)
        backend = self._backend("json", "urllib")
        with self.assertRaises((TypeError, ValueError, MCPHTTPProtocolError)):
            backend.request({"jsonrpc": "1.0", "id": 1, "method": "tools/list"})
        backend.close()
        with self.assertRaises(BackendClosedError):
            backend.request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})

    def test_close_is_concurrent_idempotent_and_deletes_once(self) -> None:
        backend = self._backend("stream", "urllib")
        _initialize(backend)
        self.server.wait_for_method("GET")
        threads = [threading.Thread(target=backend.close) for _ in range(4)]
        started = time.monotonic()
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive())
        self.assertLess(time.monotonic() - started, 2)
        self.assertEqual(len(self.server.wait_for_method("DELETE")), 1)
        self.assertEqual(backend.listener_status, "closed")


if __name__ == "__main__":
    unittest.main()
