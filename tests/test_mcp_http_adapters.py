from __future__ import annotations

import importlib
import json
import math
import socket
import threading
import unittest
from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.request import ProxyHandler

from traceguard.mcp_http_types import AdapterRequestError, DeliveryState


_STREAM_BODY = b"data: {}\n\n" * 15_000
_SECRET_PARTS = (
    "43119",
    "private-path",
    "query-secret",
    "body-secret",
    "header-secret",
    "token-secret",
)


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False

    def handle_error(self, request, client_address) -> None:
        return


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def version_string(self) -> str:
        return "contract-server"

    def _record(self, body: bytes = b"") -> None:
        with self.server.record_lock:
            self.server.records.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "headers": {name.lower(): value for name, value in self.headers.items()},
                    "body": body,
                }
            )

    def _respond(self, status: int, body: bytes = b"", **headers: str) -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        if body:
            self.wfile.write(body)
            self.wfile.flush()

    def do_POST(self) -> None:
        length = int(self.headers.get("content-length", "0"))
        body = self.rfile.read(length)
        self._record(body)
        self._respond(
            200,
            b"{}",
            Content_Type="application/json",
            Mcp_Session_Id="session-response",
            Set_Cookie="cookie-secret",
            X_Private="private-secret",
        )

    def do_GET(self) -> None:
        self._record()
        if self.path.startswith("/redirect"):
            self._respond(302, Location="/redirect-target")
            return
        if self.path.startswith("/redirect-target"):
            self._respond(200, b"followed")
            return
        if self.path.startswith("/interrupt"):
            self.send_response(200)
            self.send_header("Content-Length", "64")
            self.end_headers()
            self.wfile.write(b"partial!")
            self.wfile.flush()
            self.connection.shutdown(socket.SHUT_RDWR)
            self.connection.close()
            return
        if self.path.startswith("/slow"):
            body = b"data: {}\n\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.flush()
            self.server.slow_started.set()
            if self.server.slow_release.wait(timeout=2):
                self.wfile.write(body)
                self.wfile.flush()
            return
        if self.path.startswith("/status-503"):
            self._respond(503, b"unavailable", Retry_After="4")
            return
        self._respond(
            200,
            _STREAM_BODY,
            Content_Type="text/event-stream",
            Retry_After="3",
            Authorization="Bearer response-secret",
            Cookie="cookie-secret",
        )

    def do_DELETE(self) -> None:
        self._record()
        self._respond(204)

    def log_message(self, format: str, *args: object) -> None:
        return


class _MaliciousStr(str):
    def __str__(self) -> str:
        raise AssertionError("malicious __str__ must not be called")

    def __format__(self, format_spec: str) -> str:
        raise AssertionError("malicious __format__ must not be called")


class AdapterContractMixin:
    adapter_class = None

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.server = _Server(("127.0.0.1", 0), _Handler)
        cls.server.records = []
        cls.server.record_lock = threading.Lock()
        cls.server.slow_started = threading.Event()
        cls.server.slow_release = threading.Event()
        cls.port = cls.server.server_address[1]
        cls.endpoint = f"http://127.0.0.1:{cls.port}"
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.server_thread.join(timeout=2)
        if cls.server_thread.is_alive():
            raise AssertionError("loopback server did not stop")
        super().tearDownClass()

    def setUp(self) -> None:
        self.adapter = self.adapter_class()
        self.server.slow_started.clear()
        self.server.slow_release.clear()
        with self.server.record_lock:
            self.server.records.clear()

    def tearDown(self) -> None:
        self.server.slow_release.set()
        self.adapter.close()

    def _open(self, method: str, path: str, *, body: bytes | None = None):
        return self.adapter.open(
            method,
            self.endpoint + path,
            headers={
                "Mcp-Session-Id": "request-session",
                "Authorization": "Bearer token-secret",
                "X-Test": "header-secret",
            },
            body=body,
            timeout=2.0,
        )

    def test_post_get_delete_preserve_request_contract(self) -> None:
        cases = (
            ("POST", "/post", b"{}", 200, b"{}"),
            ("GET", "/stream", None, 200, _STREAM_BODY),
            ("DELETE", "/delete", None, 204, b""),
        )
        for method, path, body, status, expected in cases:
            with self.subTest(method=method):
                exchange = self._open(method, path, body=body)
                try:
                    self.assertEqual(exchange.status, status)
                    self.assertEqual(exchange.delivery_state, DeliveryState.SENT)
                    self.assertEqual(b"".join(exchange.iter_bytes()), expected)
                finally:
                    exchange.close()
        with self.server.record_lock:
            records = list(self.server.records)
        self.assertEqual([record["method"] for record in records], ["POST", "GET", "DELETE"])
        self.assertEqual(records[0]["body"], b"{}")
        for record in records:
            self.assertEqual(record["headers"]["mcp-session-id"], "request-session")
            self.assertEqual(record["headers"]["authorization"], "Bearer token-secret")

    def test_streaming_chunks_are_exact_bytes_and_bounded(self) -> None:
        exchange = self._open("GET", "/stream")
        chunks = list(exchange.iter_bytes())
        exchange.close()
        self.assertEqual(b"".join(chunks), _STREAM_BODY)
        self.assertTrue(chunks)
        self.assertTrue(all(type(chunk) is bytes and 0 < len(chunk) <= 65_536 for chunk in chunks))
        self.assertEqual(list(exchange.iter_bytes()), [])

    def test_open_does_not_eagerly_buffer_slow_stream(self) -> None:
        exchange = self._open("GET", "/slow")
        self.assertTrue(self.server.slow_started.wait(timeout=1))
        self.server.slow_release.set()
        try:
            self.assertEqual(b"".join(exchange.iter_bytes()), b"data: {}\n\n")
        finally:
            exchange.close()

    def test_http_error_status_is_a_sent_exchange(self) -> None:
        exchange = self._open("GET", "/status-503")
        try:
            self.assertEqual(exchange.status, 503)
            self.assertEqual(exchange.delivery_state, DeliveryState.SENT)
            self.assertEqual(exchange.headers["retry-after"], "4")
            self.assertEqual(b"".join(exchange.iter_bytes()), b"unavailable")
        finally:
            exchange.close()

    def test_redirect_is_returned_without_following_or_forwarding_credentials(self) -> None:
        exchange = self._open("GET", "/redirect")
        try:
            self.assertEqual(exchange.status, 302)
            self.assertEqual(exchange.delivery_state, DeliveryState.SENT)
        finally:
            exchange.close()
        with self.server.record_lock:
            records = list(self.server.records)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["path"], "/redirect")

    def test_response_headers_are_lowercase_allowlisted(self) -> None:
        exchange = self._open("POST", "/post", body=b"{}")
        try:
            self.assertEqual(
                exchange.headers,
                {
                    "content-type": "application/json",
                    "mcp-session-id": "session-response",
                    "server": "contract-server",
                },
            )
            self.assertNotIn("set-cookie", exchange.headers)
            self.assertNotIn("authorization", exchange.headers)
        finally:
            exchange.close()

    def test_invalid_local_inputs_are_not_sent_and_safely_redacted(self) -> None:
        invalid_cases = (
            (_MaliciousStr("GET"), "http://127.0.0.1:43119/private-path?query-secret", {}, None, 1.0),
            ("PATCH", "http://127.0.0.1:43119/private-path?query-secret", {}, None, 1.0),
            ("GET", "not-http://host/private-path?query-secret", {}, None, 1.0),
            ("GET", _MaliciousStr("http://127.0.0.1:43119/private-path?query-secret"), {}, None, 1.0),
            (
                "GET",
                "http://127.0.0.1:43119/private-path?query-secret",
                {_MaliciousStr("X"): "header-secret"},
                None,
                1.0,
            ),
            (
                "GET",
                "http://127.0.0.1:43119/private-path?query-secret",
                {"X": _MaliciousStr("header-secret")},
                None,
                1.0,
            ),
            ("GET", "http://127.0.0.1:43119/private-path?query-secret", {}, "body-secret", 1.0),
            ("GET", "http://127.0.0.1:43119/private-path?query-secret", {}, None, True),
            ("GET", "http://127.0.0.1:43119/private-path?query-secret", {}, None, math.inf),
        )
        for method, endpoint, headers, body, timeout in invalid_cases:
            with self.subTest(
                method_type=type(method).__name__,
                endpoint_type=type(endpoint).__name__,
                timeout=timeout,
            ):
                with self.assertRaises(AdapterRequestError) as caught:
                    self.adapter.open(method, endpoint, headers=headers, body=body, timeout=timeout)
                self.assertEqual(caught.exception.delivery_state, DeliveryState.NOT_SENT)
                self._assert_safe_error(caught.exception)

    def test_invalid_header_syntax_is_not_sent_or_disclosed(self) -> None:
        invalid_headers = (
            {"X-Test": "snowman-\u2603-value-secret"},
            {"X-Test": "safe\r\nX-Injected: crlf-value-secret"},
            {"Bad Name": "illegal-name-value-secret"},
            {"X-Snowman-\u2603": "unicode-name-value-secret"},
        )
        with self.server.record_lock:
            initial_count = len(self.server.records)
        for headers in invalid_headers:
            with self.subTest(headers=tuple(headers)):
                with self.assertRaises(AdapterRequestError) as caught:
                    self.adapter.open(
                        "POST",
                        self.endpoint + "/post",
                        headers=headers,
                        body=b"{}",
                        timeout=1.0,
                    )
                self.assertEqual(caught.exception.delivery_state, DeliveryState.NOT_SENT)
                serialized = (
                    str(caught.exception),
                    repr(vars(caught.exception)),
                    json.dumps(vars(caught.exception), default=str),
                )
                for secret in (
                    "snowman",
                    "value-secret",
                    "crlf",
                    "Injected",
                    "illegal-name",
                    "unicode-name",
                ):
                    for value in serialized:
                        self.assertNotIn(secret, value)
        with self.server.record_lock:
            self.assertEqual(len(self.server.records), initial_count)

    def test_header_values_with_edge_whitespace_are_not_sent(self) -> None:
        invalid_values = (
            " leading-secret",
            "trailing-secret ",
            "\tleading-secret",
            "trailing-secret\t",
        )
        with self.server.record_lock:
            initial_count = len(self.server.records)
        for value in invalid_values:
            with self.subTest(value=repr(value)):
                with self.assertRaises(AdapterRequestError) as caught:
                    self.adapter.open(
                        "POST",
                        self.endpoint + "/post",
                        headers={"X-Test": value},
                        body=b"{}",
                        timeout=1.0,
                    )
                self.assertEqual(caught.exception.delivery_state, DeliveryState.NOT_SENT)
                for serialized in (
                    str(caught.exception),
                    repr(vars(caught.exception)),
                    json.dumps(vars(caught.exception), default=str),
                ):
                    self.assertNotIn("leading-secret", serialized)
                    self.assertNotIn("trailing-secret", serialized)
        with self.server.record_lock:
            self.assertEqual(len(self.server.records), initial_count)

    def test_unicode_endpoint_components_are_not_sent_or_disclosed(self) -> None:
        endpoints = (
            self.endpoint + "/private-snowman-\u2603-path",
            "http://snowman-\u2603.invalid/private-host-path",
        )
        with self.server.record_lock:
            initial_count = len(self.server.records)
        for endpoint in endpoints:
            with self.subTest(component="path" if endpoint.startswith(self.endpoint) else "host"):
                with self.assertRaises(AdapterRequestError) as caught:
                    self.adapter.open(
                        "GET",
                        endpoint,
                        headers={},
                        body=None,
                        timeout=1.0,
                    )
                self.assertEqual(caught.exception.delivery_state, DeliveryState.NOT_SENT)
                self.assertIsNone(caught.exception.endpoint_fingerprint)
                for serialized in (
                    str(caught.exception),
                    repr(vars(caught.exception)),
                    json.dumps(vars(caught.exception), default=str),
                ):
                    self.assertNotIn("\u2603", serialized)
                    self.assertNotIn("xn--", serialized)
                    self.assertNotIn("private-snowman", serialized)
                    self.assertNotIn("private-host", serialized)
        with self.server.record_lock:
            self.assertEqual(len(self.server.records), initial_count)

    def test_connection_refusal_is_unknown_and_safely_redacted(self) -> None:
        with self.assertRaises(AdapterRequestError) as caught:
            self.adapter.open(
                "POST",
                "http://127.0.0.1:43119/private-path?query-secret",
                headers={"Authorization": "Bearer token-secret", "X-Test": "header-secret"},
                body=b"body-secret",
                timeout=0.2,
            )
        self.assertEqual(caught.exception.delivery_state, DeliveryState.UNKNOWN)
        self._assert_safe_error(caught.exception)

    def test_interrupted_read_is_unknown_and_safely_redacted(self) -> None:
        exchange = self._open("GET", "/interrupt?query-secret")
        with self.assertRaises(AdapterRequestError) as caught:
            list(exchange.iter_bytes())
        exchange.close()
        self.assertEqual(caught.exception.delivery_state, DeliveryState.UNKNOWN)
        self._assert_safe_error(caught.exception)

    def test_exchange_and_adapter_close_are_concurrent_and_idempotent(self) -> None:
        exchange = self._open("GET", "/stream")
        threads = [threading.Thread(target=exchange.close) for _ in range(8)]
        threads += [threading.Thread(target=self.adapter.close) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive())
        exchange.close()
        self.adapter.close()

    def test_bytearray_body_is_copied_before_request(self) -> None:
        body = bytearray(b"{}")
        exchange = self.adapter.open(
            "POST",
            self.endpoint + "/post",
            headers={"Content-Type": "application/json"},
            body=body,
            timeout=2,
        )
        body[:] = b"XX"
        try:
            list(exchange.iter_bytes())
        finally:
            exchange.close()
        with self.server.record_lock:
            self.assertEqual(self.server.records[-1]["body"], b"{}")

    def _assert_safe_error(self, error: AdapterRequestError) -> None:
        serialized = (str(error), repr(vars(error)), json.dumps(vars(error), default=str))
        for secret in _SECRET_PARTS + (str(self.port),):
            for value in serialized:
                self.assertNotIn(secret, value)
        self.assertIsNotNone(error.cause_type)


class HttpxAdapterContractTests(AdapterContractMixin, unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from traceguard.mcp_http_adapters import HttpxTransportAdapter

        cls.adapter_class = HttpxTransportAdapter
        super().setUpClass()

    def test_client_disables_environment_proxies_and_redirects(self) -> None:
        self.assertFalse(self.adapter._client._trust_env)
        self.assertFalse(self.adapter._client.follow_redirects)


class UrllibAdapterContractTests(AdapterContractMixin, unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from traceguard.mcp_http_adapters import UrllibTransportAdapter

        cls.adapter_class = UrllibTransportAdapter
        super().setUpClass()

    def test_opener_ignores_environment_proxy_discovery(self) -> None:
        with mock.patch(
            "urllib.request.getproxies",
            return_value={"http": "http://proxy.invalid:8080"},
        ) as getproxies, mock.patch(
            "traceguard.mcp_http_adapters.ProxyHandler",
            wraps=ProxyHandler,
        ) as proxy_handler:
            adapter = self.adapter_class()
        try:
            proxy_handler.assert_called_once_with({})
            getproxies.assert_not_called()
        finally:
            adapter.close()


class AdapterSelectionTests(unittest.TestCase):
    def test_explicit_and_unknown_adapter_selection(self) -> None:
        from traceguard.mcp_http_adapters import HttpxTransportAdapter, UrllibTransportAdapter, build_http_adapter

        adapters = (build_http_adapter("httpx"), build_http_adapter("urllib"))
        try:
            self.assertIsInstance(adapters[0], HttpxTransportAdapter)
            self.assertIsInstance(adapters[1], UrllibTransportAdapter)
        finally:
            for adapter in adapters:
                adapter.close()
        with self.assertRaises(ValueError):
            build_http_adapter("requests")

    def test_auto_prefers_httpx_when_importable(self) -> None:
        from traceguard.mcp_http_adapters import HttpxTransportAdapter, build_http_adapter

        adapter = build_http_adapter()
        try:
            self.assertIsInstance(adapter, HttpxTransportAdapter)
        finally:
            adapter.close()

    def test_auto_falls_back_but_explicit_httpx_has_actionable_safe_error(self) -> None:
        from traceguard.mcp_http_adapters import UrllibTransportAdapter, build_http_adapter

        real_import = importlib.import_module

        def missing_httpx(name: str, package: str | None = None):
            if name == "httpx":
                raise ModuleNotFoundError("sensitive import path", name="httpx")
            return real_import(name, package)

        with mock.patch("importlib.import_module", side_effect=missing_httpx):
            adapter = build_http_adapter("auto")
            try:
                self.assertIsInstance(adapter, UrllibTransportAdapter)
            finally:
                adapter.close()
            with self.assertRaises(RuntimeError) as caught:
                build_http_adapter("httpx")
        self.assertIn("install", str(caught.exception).lower())
        self.assertNotIn("sensitive", str(caught.exception).lower())
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)

    def test_transitive_httpx_import_failure_never_silently_falls_back(self) -> None:
        from traceguard.mcp_http_adapters import build_http_adapter

        def broken_httpx(name: str, package: str | None = None):
            if name == "httpx":
                raise ModuleNotFoundError("transitive-sensitive", name="httpcore")
            return importlib.import_module(name, package)

        for adapter_name in ("auto", "httpx"):
            with self.subTest(adapter_name=adapter_name):
                with mock.patch("importlib.import_module", side_effect=broken_httpx):
                    with self.assertRaises(RuntimeError) as caught:
                        build_http_adapter(adapter_name)
                self.assertIn("install", str(caught.exception).lower())
                self.assertNotIn("transitive-sensitive", str(caught.exception))
                self.assertNotIn("httpcore", str(caught.exception))
                self.assertIsNone(caught.exception.__context__)
                self.assertIsNone(caught.exception.__cause__)


if __name__ == "__main__":
    unittest.main()
