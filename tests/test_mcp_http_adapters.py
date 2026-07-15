from __future__ import annotations

import gzip
import gc
import importlib
import ipaddress
import json
import math
import os
import socket
import threading
import time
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
                    "client_port": self.client_address[1],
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
        if self.path.startswith("/slow-headers"):
            with self.server.slow_headers_lock:
                self.server.slow_headers_received += 1
                self.server.slow_headers_one_received.set()
                if self.server.slow_headers_received >= 2:
                    self.server.slow_headers_two_received.set()
            if self.server.slow_headers_release.wait(timeout=3):
                self._respond(200, b"slow headers")
            return
        if self.path.startswith("/drip-headers"):
            self.server.drip_headers_started.set()
            try:
                self.connection.sendall(b"HTTP/1.1 200 OK\r\nX-Drip: ")
                while not self.server.drip_headers_release.wait(0.01):
                    self.connection.sendall(b"x")
                self.connection.sendall(b"\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass
            finally:
                self.server.drip_headers_finished.set()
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
        if self.path.startswith("/gzip"):
            body = gzip.compress(b"encoded-body-secret")
            self._respond(200, body, Content_Encoding="gzip")
            return
        if self.path.startswith("/duplicate-session"):
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.send_header("Mcp-Session-Id", "duplicate-session-one")
            self.send_header("Mcp-Session-Id", "duplicate-session-two")
            self.end_headers()
            return
        if self.path.startswith("/duplicate-content-type"):
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.send_header("Content-Type", "duplicate-content-type-one")
            self.send_header("Content-Type", "duplicate-content-type-two")
            self.end_headers()
            return
        if self.path.startswith("/duplicate-server"):
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.send_header("Server", "duplicate-server-secret")
            self.end_headers()
            return
        if self.path.startswith("/duplicate-retry"):
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.send_header("Retry-After", "duplicate-retry-one")
            self.send_header("Retry-After", "duplicate-retry-two")
            self.end_headers()
            return
        if self.path.startswith("/blocking"):
            self.send_response(200)
            self.send_header("Content-Length", "32")
            self.end_headers()
            self.wfile.flush()
            self.server.blocking_headers_sent.set()
            try:
                if self.server.blocking_release.wait(timeout=3):
                    self.wfile.write(b"x" * 32)
                    self.wfile.flush()
            finally:
                self.server.blocking_finished.set()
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
        cls.server.slow_headers_lock = threading.Lock()
        cls.server.slow_headers_received = 0
        cls.server.slow_headers_one_received = threading.Event()
        cls.server.slow_headers_two_received = threading.Event()
        cls.server.slow_headers_release = threading.Event()
        cls.server.drip_headers_started = threading.Event()
        cls.server.drip_headers_release = threading.Event()
        cls.server.drip_headers_finished = threading.Event()
        cls.server.blocking_headers_sent = threading.Event()
        cls.server.blocking_release = threading.Event()
        cls.server.blocking_finished = threading.Event()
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
        with self.server.slow_headers_lock:
            self.server.slow_headers_received = 0
        self.server.slow_headers_one_received.clear()
        self.server.slow_headers_two_received.clear()
        self.server.slow_headers_release.clear()
        self.server.drip_headers_started.clear()
        self.server.drip_headers_release.clear()
        self.server.drip_headers_finished.clear()
        self.server.blocking_headers_sent.clear()
        self.server.blocking_release.clear()
        self.server.blocking_finished.clear()
        with self.server.record_lock:
            self.server.records.clear()

    def tearDown(self) -> None:
        self.server.slow_release.set()
        self.server.slow_headers_release.set()
        self.server.drip_headers_release.set()
        self.server.blocking_release.set()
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
            self.assertEqual(record["headers"]["accept-encoding"], "identity")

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

    def test_non_identity_request_encoding_is_rejected_before_send(self) -> None:
        with self.server.record_lock:
            initial_count = len(self.server.records)
        with self.assertRaises(AdapterRequestError) as caught:
            self.adapter.open(
                "GET",
                self.endpoint + "/stream",
                headers={"Accept-Encoding": "gzip-request-secret"},
                body=None,
                timeout=1.0,
            )
        self.assertEqual(caught.exception.delivery_state, DeliveryState.NOT_SENT)
        self.assertNotIn("gzip-request-secret", str(caught.exception))
        self.assertNotIn("gzip-request-secret", repr(vars(caught.exception)))
        with self.server.record_lock:
            self.assertEqual(len(self.server.records), initial_count)

    def test_explicit_identity_request_encoding_is_normalized(self) -> None:
        exchange = self.adapter.open(
            "GET",
            self.endpoint + "/stream",
            headers={"accept-encoding": "Identity"},
            body=None,
            timeout=1.0,
        )
        exchange.close()
        with self.server.record_lock:
            record = self.server.records[-1]
        self.assertEqual(record["headers"]["accept-encoding"], "identity")

    def test_encoded_response_is_rejected_as_sent_before_body_read(self) -> None:
        with self.assertRaises(AdapterRequestError) as caught:
            self._open("GET", "/gzip")
        self.assertEqual(caught.exception.delivery_state, DeliveryState.SENT)
        for serialized in (str(caught.exception), repr(vars(caught.exception))):
            self.assertNotIn("gzip", serialized.lower())
            self.assertNotIn("encoded-body-secret", serialized)

    def test_duplicate_safe_singleton_response_headers_are_rejected(self) -> None:
        for path, secrets in (
            ("/duplicate-session", ("duplicate-session-one", "duplicate-session-two")),
            ("/duplicate-retry", ("duplicate-retry-one", "duplicate-retry-two")),
            (
                "/duplicate-content-type",
                ("duplicate-content-type-one", "duplicate-content-type-two"),
            ),
            ("/duplicate-server", ("duplicate-server-secret",)),
        ):
            with self.subTest(path=path):
                with self.assertRaises(AdapterRequestError) as caught:
                    self._open("GET", path)
                self.assertEqual(caught.exception.delivery_state, DeliveryState.SENT)
                for serialized in (str(caught.exception), repr(vars(caught.exception))):
                    for secret in secrets:
                        self.assertNotIn(secret, serialized)

    def test_only_one_iterator_may_claim_an_exchange(self) -> None:
        exchange = self._open("GET", "/stream")
        first = exchange.iter_bytes()
        with self.assertRaises(AdapterRequestError) as caught:
            exchange.iter_bytes()
        self.assertEqual(caught.exception.delivery_state, DeliveryState.SENT)
        try:
            self.assertEqual(b"".join(first), _STREAM_BODY)
        finally:
            exchange.close()

    def test_concurrent_iterators_have_exactly_one_winner(self) -> None:
        exchange = self._open("GET", "/stream")
        barrier = threading.Barrier(3)
        results: list[object] = []

        def claim_iterator() -> None:
            barrier.wait()
            try:
                results.append(exchange.iter_bytes())
            except BaseException as exc:
                results.append(exc)

        readers = [threading.Thread(target=claim_iterator) for _ in range(2)]
        try:
            for reader in readers:
                reader.start()
            barrier.wait()
            for reader in readers:
                reader.join(timeout=1)
                self.assertFalse(reader.is_alive())
            errors = [item for item in results if isinstance(item, BaseException)]
            self.assertEqual(len(results), 2)
            self.assertEqual(len(errors), 1)
            self.assertIsInstance(errors[0], AdapterRequestError)
            self.assertEqual(errors[0].delivery_state, DeliveryState.SENT)
        finally:
            exchange.close()

    def test_active_blocking_read_is_interrupted_by_exchange_and_adapter_close(self) -> None:
        for close_owner in ("exchange", "adapter"):
            with self.subTest(close_owner=close_owner):
                adapter = self.adapter_class()
                exchange = None
                reader = None
                closer = None
                self.server.blocking_headers_sent.clear()
                self.server.blocking_release.clear()
                self.server.blocking_finished.clear()
                reader_result: list[BaseException] = []
                try:
                    exchange = adapter.open(
                        "GET",
                        self.endpoint + "/blocking",
                        headers={},
                        body=None,
                        timeout=2.0,
                    )
                    self.assertTrue(self.server.blocking_headers_sent.wait(timeout=1))

                    read_entered = threading.Event()
                    response = exchange._response
                    if self.adapter_class.__name__.startswith("Httpx"):
                        original_iter_bytes = response.iter_bytes

                        def observed_iter_bytes(*args, **kwargs):
                            read_entered.set()
                            yield from original_iter_bytes(*args, **kwargs)

                        response.iter_bytes = observed_iter_bytes
                    else:
                        original_read = response.read

                        def observed_read(*args, **kwargs):
                            read_entered.set()
                            return original_read(*args, **kwargs)

                        response.read = observed_read

                    def read_body() -> None:
                        try:
                            list(exchange.iter_bytes())
                        except BaseException as exc:
                            reader_result.append(exc)

                    reader = threading.Thread(target=read_body)
                    reader.start()
                    self.assertTrue(read_entered.wait(timeout=1))
                    close = exchange.close if close_owner == "exchange" else adapter.close
                    closer = threading.Thread(target=close)
                    closer.start()
                    closer.join(timeout=0.75)
                    reader.join(timeout=0.75)
                    self.assertFalse(closer.is_alive(), "close blocked on active response read")
                    self.assertFalse(reader.is_alive(), "active response reader was not interrupted")
                    if reader_result:
                        self.assertIsInstance(reader_result[0], AdapterRequestError)
                finally:
                    self.server.blocking_release.set()
                    self.assertTrue(self.server.blocking_finished.wait(timeout=1))
                    if exchange is not None:
                        exchange.close()
                    adapter.close()
                    for thread in (reader, closer):
                        if thread is not None:
                            thread.join(timeout=1)
                            self.assertFalse(thread.is_alive())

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

    def test_request_build_failure_is_not_sent_and_redacted(self) -> None:
        with self.server.record_lock:
            initial_count = len(self.server.records)
        with mock.patch.object(
            self.adapter._client,
            "build_request",
            side_effect=ValueError("build-sensitive-private-path"),
        ):
            with self.assertRaises(AdapterRequestError) as caught:
                self._open("GET", "/private-build-path")
        self.assertEqual(caught.exception.delivery_state, DeliveryState.NOT_SENT)
        for serialized in (str(caught.exception), repr(vars(caught.exception))):
            self.assertNotIn("build-sensitive", serialized)
            self.assertNotIn("private-build", serialized)
        with self.server.record_lock:
            self.assertEqual(len(self.server.records), initial_count)

    def test_completed_exchange_socket_is_not_reused_by_blocking_request(self) -> None:
        consumed = self._open("GET", "/stream")
        blocking = None
        reader = None
        self.assertEqual(b"".join(consumed.iter_bytes()), _STREAM_BODY)
        self.assertTrue(consumed._response.is_closed)
        try:
            blocking = self._open("GET", "/blocking")
            self.assertTrue(self.server.blocking_headers_sent.wait(timeout=1))
            with self.server.record_lock:
                records = list(self.server.records)
            self.assertNotEqual(records[-2]["client_port"], records[-1]["client_port"])
            for record in records[-2:]:
                self.assertNotEqual(
                    record["headers"].get("connection", "").lower(),
                    "close",
                )

            read_entered = threading.Event()
            original_iter_bytes = blocking._response.iter_bytes

            def observed_iter_bytes(*args, **kwargs):
                read_entered.set()
                yield from original_iter_bytes(*args, **kwargs)

            blocking._response.iter_bytes = observed_iter_bytes
            reader_result: list[object] = []

            def read_body() -> None:
                try:
                    reader_result.append(b"".join(blocking.iter_bytes()))
                except BaseException as exc:
                    reader_result.append(exc)

            reader = threading.Thread(target=read_body)
            reader.start()
            self.assertTrue(read_entered.wait(timeout=1))

            consumed.close()
            reader.join(timeout=0.2)
            self.assertTrue(reader.is_alive(), "closing A interrupted independent connection B")

            self.server.blocking_release.set()
            reader.join(timeout=1)
            self.assertFalse(reader.is_alive())
            self.assertEqual(reader_result, [b"x" * 32])
        finally:
            self.server.blocking_release.set()
            consumed.close()
            if blocking is not None:
                blocking.close()
            if reader is not None:
                reader.join(timeout=1)
                self.assertFalse(reader.is_alive())

    def test_natural_eof_close_race_does_not_interrupt_next_request(self) -> None:
        for attempt in range(10):
            with self.subTest(attempt=attempt):
                with self.server.record_lock:
                    self.server.records.clear()
                self.server.blocking_headers_sent.clear()
                self.server.blocking_release.clear()
                self.server.blocking_finished.clear()
                finishing = threading.Event()
                allow_eof = threading.Event()
                consumed = self._open("GET", "/status-503")
                blocking = None
                original_iter_bytes = consumed._response.iter_bytes

                def paused_before_eof(*args, **kwargs):
                    iterator = iter(original_iter_bytes(*args, **kwargs))
                    try:
                        yield next(iterator)
                    except StopIteration:
                        return
                    finishing.set()
                    allow_eof.wait(timeout=1)
                    yield from iterator

                consumed._response.iter_bytes = paused_before_eof
                reader_result: list[object] = []
                blocking_result: list[object] = []

                def finish_read() -> None:
                    try:
                        reader_result.append(b"".join(consumed.iter_bytes()))
                    except BaseException as exc:
                        reader_result.append(exc)

                def read_blocking() -> None:
                    try:
                        blocking_result.append(b"".join(blocking.iter_bytes()))
                    except BaseException as exc:
                        blocking_result.append(exc)

                reader = threading.Thread(target=finish_read)
                blocking_reader = threading.Thread(target=read_blocking)
                try:
                    reader.start()
                    self.assertTrue(finishing.wait(timeout=1))
                    self.assertTrue(consumed._response.is_closed)
                    blocking = self._open("GET", "/blocking")
                    self.assertTrue(self.server.blocking_headers_sent.wait(timeout=1))
                    with self.server.record_lock:
                        records = list(self.server.records)
                    self.assertNotEqual(records[0]["client_port"], records[1]["client_port"])
                    blocking_reader.start()
                    consumed.close()
                    blocking_reader.join(timeout=0.05)
                    self.assertTrue(
                        blocking_reader.is_alive(),
                        "closing A interrupted B during the natural-EOF race",
                    )
                    allow_eof.set()
                    self.server.blocking_release.set()
                    for thread in (reader, blocking_reader):
                        thread.join(timeout=1)
                        self.assertFalse(thread.is_alive())
                    self.assertEqual(reader_result, [b"unavailable"])
                    self.assertEqual(blocking_result, [b"x" * 32])
                finally:
                    allow_eof.set()
                    self.server.blocking_release.set()
                    consumed.close()
                    if blocking is not None:
                        blocking.close()
                    for thread in (reader, blocking_reader):
                        if thread.ident is not None:
                            thread.join(timeout=1)
                            self.assertFalse(thread.is_alive())

    def test_slow_header_opens_are_concurrent(self) -> None:
        results: list[object] = []

        def open_slow_headers() -> None:
            exchange = None
            try:
                exchange = self._open("GET", "/slow-headers")
                results.append(b"".join(exchange.iter_bytes()))
            except BaseException as exc:
                results.append(exc)
            finally:
                if exchange is not None:
                    exchange.close()

        openers = [threading.Thread(target=open_slow_headers) for _ in range(2)]
        try:
            for opener in openers:
                opener.start()
            self.assertTrue(
                self.server.slow_headers_two_received.wait(timeout=0.75),
                "slow response headers serialized concurrent opens",
            )
            self.server.slow_headers_release.set()
            for opener in openers:
                opener.join(timeout=1)
                self.assertFalse(opener.is_alive())
            self.assertEqual(results, [b"slow headers", b"slow headers"])
        finally:
            self.server.slow_headers_release.set()
            for opener in openers:
                opener.join(timeout=1)
                self.assertFalse(opener.is_alive())

    def test_slow_header_open_does_not_delay_active_exchange_close(self) -> None:
        active = self._open("GET", "/blocking")
        self.assertTrue(self.server.blocking_headers_sent.wait(timeout=1))
        read_entered = threading.Event()
        original_iter_bytes = active._response.iter_bytes

        def observed_iter_bytes(*args, **kwargs):
            read_entered.set()
            yield from original_iter_bytes(*args, **kwargs)

        active._response.iter_bytes = observed_iter_bytes
        active_result: list[object] = []
        slow_result: list[object] = []

        def read_active() -> None:
            try:
                active_result.append(b"".join(active.iter_bytes()))
            except BaseException as exc:
                active_result.append(exc)

        def open_slow_headers() -> None:
            exchange = None
            try:
                exchange = self._open("GET", "/slow-headers")
                slow_result.append(b"".join(exchange.iter_bytes()))
            except BaseException as exc:
                slow_result.append(exc)
            finally:
                if exchange is not None:
                    exchange.close()

        reader = threading.Thread(target=read_active)
        opener = threading.Thread(target=open_slow_headers)
        closer = threading.Thread(target=active.close)
        try:
            reader.start()
            self.assertTrue(read_entered.wait(timeout=1))
            opener.start()
            self.assertTrue(self.server.slow_headers_one_received.wait(timeout=1))
            closer.start()
            closer.join(timeout=0.5)
            reader.join(timeout=0.5)
            self.assertFalse(closer.is_alive(), "active close waited for unrelated headers")
            self.assertFalse(reader.is_alive(), "active reader was not interrupted")
            self.assertEqual(len(active_result), 1)
            if isinstance(active_result[0], BaseException):
                self.assertIsInstance(active_result[0], AdapterRequestError)
            self.assertTrue(opener.is_alive())
            self.server.slow_headers_release.set()
            opener.join(timeout=1)
            self.assertFalse(opener.is_alive())
            self.assertEqual(slow_result, [b"slow headers"])
        finally:
            self.server.blocking_release.set()
            self.server.slow_headers_release.set()
            active.close()
            for thread in (reader, opener, closer):
                if thread.ident is not None:
                    thread.join(timeout=1)
                    self.assertFalse(thread.is_alive())

    def test_adapter_close_does_not_wait_for_slow_response_headers(self) -> None:
        slow_result: list[object] = []

        def open_slow_headers() -> None:
            exchange = None
            try:
                exchange = self._open("GET", "/slow-headers")
                slow_result.append(b"".join(exchange.iter_bytes()))
            except BaseException as exc:
                slow_result.append(exc)
            finally:
                if exchange is not None:
                    exchange.close()

        opener = threading.Thread(target=open_slow_headers)
        closer = threading.Thread(target=self.adapter.close)
        try:
            opener.start()
            self.assertTrue(self.server.slow_headers_one_received.wait(timeout=1))
            closer.start()
            closer.join(timeout=0.5)
            self.assertFalse(closer.is_alive(), "adapter close waited for response headers")
            self.server.slow_headers_release.set()
            opener.join(timeout=1)
            self.assertFalse(opener.is_alive())
            self.assertEqual(len(slow_result), 1)
            if isinstance(slow_result[0], BaseException):
                self.assertIsInstance(slow_result[0], AdapterRequestError)
        finally:
            self.server.slow_headers_release.set()
            for thread in (opener, closer):
                if thread.ident is not None:
                    thread.join(timeout=1)
                self.assertFalse(thread.is_alive())

    def test_control_open_cancel_interrupts_slow_drip_response_headers(self) -> None:
        cancel = threading.Event()
        results: list[object] = []

        def open_control() -> None:
            exchange = None
            try:
                exchange = self.adapter.open_control(
                    "GET",
                    self.endpoint + "/drip-headers",
                    headers={"Accept": "text/event-stream"},
                    body=None,
                    timeout=1.0,
                    cancel_event=cancel,
                    absolute_deadline=time.monotonic() + 1.0,
                    resolved_address=("127.0.0.1", self.port),
                )
                results.append(exchange.status)
            except BaseException as exc:
                results.append(exc)
            finally:
                if exchange is not None:
                    exchange.close()

        opener = threading.Thread(target=open_control)
        opener.start()
        try:
            self.assertTrue(self.server.drip_headers_started.wait(1))
            started = time.monotonic()
            cancel.set()
            opener.join(timeout=0.3)
            self.assertFalse(opener.is_alive())
            self.assertLess(time.monotonic() - started, 0.3)
            self.assertEqual(len(results), 1)
            self.assertIsInstance(results[0], AdapterRequestError)
            self.assertNotIn("drip", str(results[0]))
        finally:
            self.server.drip_headers_release.set()
            opener.join(timeout=1)
            self.assertFalse(opener.is_alive())
            self.assertTrue(self.server.drip_headers_finished.wait(1))

    def test_exchange_captures_valid_loopback_peer_address(self) -> None:
        exchange = self._open("POST", "/post", body=b"{}")
        try:
            peer = exchange.peer_address
            self.assertIs(type(peer), tuple)
            self.assertEqual(len(peer), 2)
            self.assertTrue(ipaddress.ip_address(peer[0]).is_loopback)
            self.assertEqual(peer[1], self.port)
        finally:
            exchange.close()

    def test_control_open_without_resolved_address_fails_before_dns(self) -> None:
        with mock.patch("socket.getaddrinfo", side_effect=AssertionError("dns called")) as resolver:
            with self.assertRaises(AdapterRequestError) as caught:
                self.adapter.open_control(
                    "GET",
                    self.endpoint + "/drip-headers",
                    headers={"Accept": "text/event-stream"},
                    body=None,
                    timeout=1.0,
                    cancel_event=threading.Event(),
                    absolute_deadline=time.monotonic() + 1.0,
                    resolved_address=None,
                )
        self.assertEqual(caught.exception.delivery_state, DeliveryState.NOT_SENT)
        resolver.assert_not_called()

    def test_control_cancel_during_connect_sends_no_request_bytes(self) -> None:
        cancel = threading.Event()
        connect_entered = threading.Event()
        release_connect = threading.Event()
        results: list[object] = []
        original_connect = socket.socket.connect
        with self.server.record_lock:
            initial_records = len(self.server.records)

        def blocked_connect(sock, address) -> None:
            if address[1] == self.port:
                connect_entered.set()
                release_connect.wait(1)
            original_connect(sock, address)

        def open_control() -> None:
            try:
                self.adapter.open_control(
                    "DELETE",
                    self.endpoint + "/cancelled-connect",
                    headers={"Mcp-Session-Id": "request-session"},
                    body=None,
                    timeout=1.0,
                    cancel_event=cancel,
                    absolute_deadline=time.monotonic() + 1.0,
                    resolved_address=("127.0.0.1", self.port),
                )
            except BaseException as exc:
                results.append(exc)

        with mock.patch.object(socket.socket, "connect", blocked_connect):
            opener = threading.Thread(target=open_control)
            opener.start()
            self.assertTrue(connect_entered.wait(1))
            cancel.set()
            release_connect.set()
            opener.join(timeout=0.3)
        self.assertFalse(opener.is_alive())
        self.assertEqual(len(results), 1)
        self.assertIsInstance(results[0], AdapterRequestError)
        with self.server.record_lock:
            self.assertEqual(len(self.server.records), initial_records)

    def test_adapter_close_during_control_connect_sends_no_request_bytes(self) -> None:
        cancel = threading.Event()
        connect_entered = threading.Event()
        release_connect = threading.Event()
        results: list[object] = []
        original_connect = socket.socket.connect
        with self.server.record_lock:
            initial_records = len(self.server.records)

        def blocked_connect(sock, address) -> None:
            if address[1] == self.port:
                connect_entered.set()
                release_connect.wait(1)
            original_connect(sock, address)

        def open_control() -> None:
            try:
                self.adapter.open_control(
                    "DELETE",
                    self.endpoint + "/closed-connect",
                    headers={"Mcp-Session-Id": "request-session"},
                    body=None,
                    timeout=1.0,
                    cancel_event=cancel,
                    absolute_deadline=time.monotonic() + 1.0,
                    resolved_address=("127.0.0.1", self.port),
                )
            except BaseException as exc:
                results.append(exc)

        with mock.patch.object(socket.socket, "connect", blocked_connect):
            opener = threading.Thread(target=open_control)
            opener.start()
            self.assertTrue(connect_entered.wait(1))
            self.adapter.close()
            release_connect.set()
            opener.join(timeout=0.3)
        self.assertFalse(opener.is_alive())
        self.assertEqual(len(results), 1)
        self.assertIsInstance(results[0], AdapterRequestError)
        with self.server.record_lock:
            self.assertEqual(len(self.server.records), initial_records)

    def test_control_connect_failure_leaves_no_thread_or_fd(self) -> None:
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        unused_port = probe.getsockname()[1]
        probe.close()
        baseline_fds = len(os.listdir("/proc/self/fd"))
        with self.assertRaises(AdapterRequestError):
            self.adapter.open_control(
                "DELETE",
                self.endpoint + "/connect-failure",
                headers={"Mcp-Session-Id": "request-session"},
                body=None,
                timeout=0.2,
                cancel_event=threading.Event(),
                absolute_deadline=time.monotonic() + 0.2,
                resolved_address=("127.0.0.1", unused_port),
            )
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline:
            leaked = [
                thread
                for thread in threading.enumerate()
                if thread.name == "traceguard-mcp-http-control-cancel"
            ]
            if not leaked:
                break
            time.sleep(0.01)
        self.assertEqual(leaked, [])
        gc.collect()
        self.assertLessEqual(len(os.listdir("/proc/self/fd")), baseline_fds + 1)

    def test_https_cancel_during_handshake_sends_no_request_bytes(self) -> None:
        class FakeSocket:
            def __init__(self) -> None:
                self.sent: list[bytes] = []

            def settimeout(self, _timeout) -> None:
                return

            def connect(self, _address) -> None:
                return

            def sendall(self, data) -> None:
                self.sent.append(bytes(data))

            def shutdown(self, _how) -> None:
                return

            def close(self) -> None:
                return

        class FakeTLSSocket(FakeSocket):
            def do_handshake(self) -> None:
                handshake_entered.set()
                release_handshake.wait(1)

        cancel = threading.Event()
        handshake_entered = threading.Event()
        release_handshake = threading.Event()
        raw_socket = FakeSocket()
        tls_socket = FakeTLSSocket()
        context = mock.Mock()
        context.wrap_socket.return_value = tls_socket
        results: list[object] = []

        def open_control() -> None:
            try:
                self.adapter.open_control(
                    "DELETE",
                    "https://mcp.example/control",
                    headers={"Mcp-Session-Id": "request-session"},
                    body=None,
                    timeout=1.0,
                    cancel_event=cancel,
                    absolute_deadline=time.monotonic() + 1.0,
                    resolved_address=("127.0.0.1", 443),
                )
            except BaseException as exc:
                results.append(exc)

        with mock.patch("traceguard.mcp_http_adapters.socket.socket", return_value=raw_socket), mock.patch(
            "traceguard.mcp_http_adapters.ssl.create_default_context",
            return_value=context,
        ), mock.patch(
            "traceguard.mcp_http_adapters._shutdown_socket",
        ):
            opener = threading.Thread(target=open_control)
            opener.start()
            self.assertTrue(handshake_entered.wait(1))
            cancel.set()
            release_handshake.set()
            opener.join(timeout=0.3)
        self.assertFalse(opener.is_alive())
        self.assertEqual(len(results), 1)
        self.assertIsInstance(results[0], AdapterRequestError)
        self.assertEqual(tls_socket.sent, [])
        context.wrap_socket.assert_called_once_with(
            raw_socket,
            server_hostname="mcp.example",
            do_handshake_on_connect=False,
        )

    def test_adapter_close_interrupts_control_slow_drip_response_headers(self) -> None:
        cancel = threading.Event()
        results: list[object] = []

        def open_control() -> None:
            try:
                self.adapter.open_control(
                    "GET",
                    self.endpoint + "/drip-headers",
                    headers={"Accept": "text/event-stream"},
                    body=None,
                    timeout=1.0,
                    cancel_event=cancel,
                    absolute_deadline=time.monotonic() + 1.0,
                    resolved_address=("127.0.0.1", self.port),
                )
            except BaseException as exc:
                results.append(exc)

        opener = threading.Thread(target=open_control)
        opener.start()
        try:
            self.assertTrue(self.server.drip_headers_started.wait(1))
            started = time.monotonic()
            self.adapter.close()
            opener.join(timeout=0.3)
            self.assertFalse(opener.is_alive())
            self.assertLess(time.monotonic() - started, 0.3)
            self.assertEqual(len(results), 1)
            self.assertIsInstance(results[0], AdapterRequestError)
        finally:
            self.server.drip_headers_release.set()
            opener.join(timeout=1)
            self.assertFalse(opener.is_alive())
            self.assertTrue(self.server.drip_headers_finished.wait(1))


class UrllibAdapterContractTests(AdapterContractMixin, unittest.TestCase):
    test_control_open_cancel_interrupts_slow_drip_response_headers = (
        HttpxAdapterContractTests.test_control_open_cancel_interrupts_slow_drip_response_headers
    )
    test_adapter_close_interrupts_control_slow_drip_response_headers = (
        HttpxAdapterContractTests.test_adapter_close_interrupts_control_slow_drip_response_headers
    )
    test_exchange_captures_valid_loopback_peer_address = (
        HttpxAdapterContractTests.test_exchange_captures_valid_loopback_peer_address
    )
    test_control_open_without_resolved_address_fails_before_dns = (
        HttpxAdapterContractTests.test_control_open_without_resolved_address_fails_before_dns
    )
    test_control_cancel_during_connect_sends_no_request_bytes = (
        HttpxAdapterContractTests.test_control_cancel_during_connect_sends_no_request_bytes
    )
    test_adapter_close_during_control_connect_sends_no_request_bytes = (
        HttpxAdapterContractTests.test_adapter_close_during_control_connect_sends_no_request_bytes
    )
    test_https_cancel_during_handshake_sends_no_request_bytes = (
        HttpxAdapterContractTests.test_https_cancel_during_handshake_sends_no_request_bytes
    )
    test_control_connect_failure_leaves_no_thread_or_fd = (
        HttpxAdapterContractTests.test_control_connect_failure_leaves_no_thread_or_fd
    )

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

    def test_request_build_failure_is_not_sent_and_redacted(self) -> None:
        with self.server.record_lock:
            initial_count = len(self.server.records)
        with mock.patch(
            "traceguard.mcp_http_adapters.Request",
            side_effect=ValueError("build-sensitive-private-path"),
        ):
            with self.assertRaises(AdapterRequestError) as caught:
                self._open("GET", "/private-build-path")
        self.assertEqual(caught.exception.delivery_state, DeliveryState.NOT_SENT)
        for serialized in (str(caught.exception), repr(vars(caught.exception))):
            self.assertNotIn("build-sensitive", serialized)
            self.assertNotIn("private-build", serialized)
        with self.server.record_lock:
            self.assertEqual(len(self.server.records), initial_count)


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

    def test_all_other_httpx_import_failures_are_fixed_and_context_free(self) -> None:
        from traceguard.mcp_http_adapters import HttpxTransportAdapter, build_http_adapter

        factories = (
            lambda: build_http_adapter("auto"),
            lambda: build_http_adapter("httpx"),
            HttpxTransportAdapter,
        )
        for error_type in (ImportError, RuntimeError):
            for factory in factories:
                with self.subTest(error_type=error_type.__name__, factory=factory):
                    def broken_import(name: str, package: str | None = None):
                        if name == "httpx":
                            raise error_type("import-sensitive-transitive-secret")
                        return importlib.import_module(name, package)

                    with mock.patch("importlib.import_module", side_effect=broken_import):
                        with self.assertRaises(RuntimeError) as caught:
                            factory()
                    serialized = (str(caught.exception), repr(vars(caught.exception)))
                    for value in serialized:
                        self.assertNotIn("import-sensitive", value)
                        self.assertNotIn("transitive-secret", value)
                    self.assertIsNone(caught.exception.__context__)
                    self.assertIsNone(caught.exception.__cause__)


class AdapterLifecycleHelperTests(unittest.TestCase):
    def test_pinned_ipv6_connection_preserves_bracketed_origin_host_header(self) -> None:
        from traceguard.mcp_http_adapters import _PinnedHTTPConnection

        fake_socket = mock.Mock()
        with mock.patch(
            "traceguard.mcp_http_adapters.socket.socket",
            return_value=fake_socket,
        ):
            connection = _PinnedHTTPConnection(
                "::1",
                port=8443,
                timeout=1.0,
                resolved_address=("2001:db8::7", 9443),
            )
            connection.request("GET", "/mcp", headers={"Accept-Encoding": "identity"})
        fake_socket.connect.assert_called_once_with(("2001:db8::7", 9443, 0, 0))
        request_bytes = b"".join(call.args[0] for call in fake_socket.sendall.call_args_list)
        self.assertIn(b"Host: [::1]:8443\r\n", request_bytes)
        self.assertNotIn(b"2001:db8::7", request_bytes)

    def test_pinned_https_connection_uses_origin_hostname_for_sni(self) -> None:
        from traceguard.mcp_http_adapters import _PinnedHTTPSConnection

        raw_socket = mock.Mock()
        wrapped_socket = mock.Mock()
        context = mock.Mock()
        context.wrap_socket.return_value = wrapped_socket
        with mock.patch(
            "traceguard.mcp_http_adapters.socket.socket",
            return_value=raw_socket,
        ):
            connection = _PinnedHTTPSConnection(
                "mcp.example",
                port=443,
                timeout=1.0,
                context=context,
                resolved_address=("2001:db8::8", 443),
            )
            connection.connect()
        raw_socket.connect.assert_called_once_with(("2001:db8::8", 443, 0, 0))
        context.wrap_socket.assert_called_once_with(
            raw_socket,
            server_hostname="mcp.example",
            do_handshake_on_connect=False,
        )
        wrapped_socket.do_handshake.assert_called_once_with()
        self.assertIs(connection.sock, wrapped_socket)

    def test_httpx_network_stream_socket_is_interrupted_via_public_accessor(self) -> None:
        from traceguard.mcp_http_adapters import _discard_httpx_response

        local, peer = socket.socketpair()

        class PublicNetworkStream:
            def get_extra_info(self, name: str):
                return local if name == "socket" else None

        class Response:
            extensions = {"network_stream": PublicNetworkStream()}

            def close(self) -> None:
                return

        try:
            peer.settimeout(0.2)
            _discard_httpx_response(Response())
            self.assertEqual(peer.recv(1), b"")
        finally:
            local.close()
            peer.close()


if __name__ == "__main__":
    unittest.main()
