import hashlib
import io
import json
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from traceguard.gateway_http import GatewayHTTPServer, _DeadlineSocketReader, build_gateway_handler
from tests.test_gateway_http import FakeBackend


class DeadlineReaderTests(unittest.TestCase):
    def test_budget_decreases_and_expired_read_never_touches_stream(self):
        connection = Mock()
        connection.makefile.return_value = io.BytesIO(b'abc')
        reader = _DeadlineSocketReader(connection)
        self.addCleanup(reader.close)
        reader.deadline = 10
        with patch('traceguard.gateway_http.time.monotonic', side_effect=[7, 9, 10]):
            self.assertEqual(reader.readinto(bytearray(1)), 1)
            self.assertEqual(reader.readinto(bytearray(1)), 1)
            with self.assertRaises(TimeoutError):
                reader.readinto(bytearray(1))
        self.assertEqual([call.args[0] for call in connection.settimeout.call_args_list], [3, 1])
        self.assertEqual(reader.stream.tell(), 2)


class GatewayReadDeadlineTests(unittest.TestCase):
    timeout = 0.35

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        credentials = Path(temporary.name) / 'clients.json'
        self.token = 'a' * 48
        credentials.write_text(json.dumps({'clients': [{
            'client_id': 'deadline-test',
            'token_sha256': hashlib.sha256(self.token.encode()).hexdigest(),
            'user_request': 'Inspect project configuration', 'workspace_root': temporary.name,
        }]}))
        credentials.chmod(0o600)
        self.options = dict(endpoint='http://backend.invalid/mcp', policy_path='policies/default.yaml',
                            credentials_path=str(credentials), backend_factory=FakeBackend)
        FakeBackend.created = []
        self.handler = build_gateway_handler(timeout=self.timeout, **self.options)
        self.server = GatewayHTTPServer(('127.0.0.1', 0), self.handler, max_connections=1)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)
        self.handler.close_sessions()

    def connect(self):
        client = socket.create_connection(self.server.server_address, timeout=2)
        self.addCleanup(client.close)
        return client

    def headers(self, length):
        return (f'POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {self.token}\r\n'
                f'Content-Type: application/json\r\nContent-Length: {length}\r\n\r\n').encode()

    def receive(self, client):
        response = b''
        while True:
            try:
                chunk = client.recv(4096)
            except ConnectionResetError:
                break
            if not chunk:
                break
            response += chunk
        return response

    def drip(self, prefix):
        client = self.connect()
        started = time.monotonic()
        client.sendall(prefix)
        stop = threading.Event()
        def send():
            while not stop.wait(0.04):
                try:
                    client.sendall(b' ')
                except OSError:
                    return
        sender = threading.Thread(target=send, daemon=True)
        sender.start()
        try:
            response = self.receive(client)
        finally:
            stop.set()
            sender.join(2)
        self.assertLess(time.monotonic() - started, self.timeout + 0.7)
        self.assertEqual(FakeBackend.created, [])
        self.assertTrue(self.server._connection_slots.acquire(timeout=2))
        self.server._connection_slots.release()
        healthy = self.connect()
        healthy.sendall(b'GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n')
        self.assertIn(b'200 OK', self.receive(healthy))
        return response

    def test_dripping_headers_expire_and_release_slot(self):
        self.assertEqual(self.drip(b'GET /health HTTP/1.1\r\nX-Slow: '), b'')

    def test_dripping_body_expires_without_backend_and_releases_slot(self):
        self.assertIn(b'400 Bad Request', self.drip(self.headers(1000) + b'{'))

    def test_fragmented_header_and_body_have_separate_budgets(self):
        body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize'}).encode()
        client = self.connect()
        headers = self.headers(len(body))
        client.sendall(headers[:-2])
        time.sleep(0.22)
        client.sendall(headers[-2:] + body[:5])
        time.sleep(0.22)
        client.sendall(body[5:])
        self.assertIn(b'200 OK', self.receive(client))
        self.assertEqual(len(FakeBackend.created), 1)

    def test_buffered_body_and_backend_processing_have_independent_budget(self):
        body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize'}).encode()
        original = FakeBackend.request
        def slow_request(backend, request):
            time.sleep(self.timeout + 0.1)
            return original(backend, request)
        with patch.object(FakeBackend, 'request', slow_request):
            client = self.connect()
            client.sendall(self.headers(len(body)) + body)
            self.assertIn(b'200 OK', self.receive(client))

    def test_invalid_timeout(self):
        for value in (0, -1, True, float('inf'), float('nan'), '1'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                build_gateway_handler(timeout=value, **self.options)
