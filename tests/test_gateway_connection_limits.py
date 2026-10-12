import socket
import threading
import unittest
from socketserver import BaseRequestHandler
from unittest.mock import patch
from traceguard.gateway_http import GatewayHTTPServer


class GatewayConnectionLimitTests(unittest.TestCase):
    def test_limit_precedes_handler_creation_and_releases_on_disconnect(self):
        entered = threading.Event()
        exited = threading.Event()
        count = []
        class Handler(BaseRequestHandler):
            def handle(self):
                count.append(1)
                entered.set()
                self.request.settimeout(2)
                self.request.recv(1)
                exited.set()
        server = GatewayHTTPServer(('127.0.0.1', 0), Handler, max_connections=1)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        sockets = []
        try:
            first = socket.create_connection(server.server_address, timeout=2); sockets.append(first)
            self.assertTrue(entered.wait(2))
            for _ in range(12):
                extra = socket.create_connection(server.server_address, timeout=2); sockets.append(extra)
                self.assertEqual(extra.recv(1), b'')
            self.assertEqual(len(count), 1)
            first.close()
            self.assertTrue(exited.wait(2))
            # Synchronize with the finally that returns the slot.
            self.assertTrue(server._connection_slots.acquire(timeout=2))
            server._connection_slots.release()
            entered.clear()
            next_client = socket.create_connection(server.server_address, timeout=2); sockets.append(next_client)
            self.assertTrue(entered.wait(2))
            self.assertEqual(len(count), 2)
        finally:
            for sock in sockets: sock.close()
            server.shutdown(); server.server_close(); thread.join(timeout=2)
        self.assertFalse(thread.is_alive())

    def test_handler_failure_returns_slot(self):
        class Handler(BaseRequestHandler):
            def handle(self): raise RuntimeError('synthetic failure')
        server = GatewayHTTPServer(('127.0.0.1', 0), Handler, max_connections=1)
        self.addCleanup(server.server_close)
        left, right = socket.socketpair()
        self.addCleanup(right.close)
        self.assertTrue(server._connection_slots.acquire(False))
        with patch.object(server, 'handle_error') as errors:
            server.process_request_thread(left, ('127.0.0.1', 0))
            errors.assert_called_once()
        self.assertTrue(server._connection_slots.acquire(False))
        self.assertEqual(right.recv(1), b'')

    def test_thread_start_failure_returns_slot(self):
        server = GatewayHTTPServer(('127.0.0.1', 0), BaseRequestHandler, max_connections=1)
        self.addCleanup(server.server_close)
        left, right = socket.socketpair()
        self.addCleanup(left.close); self.addCleanup(right.close)
        with patch('threading.Thread.start', side_effect=RuntimeError('cannot start')):
            with self.assertRaises(RuntimeError):
                server.process_request(left, ('127.0.0.1', 0))
        self.assertTrue(server._connection_slots.acquire(False))

    def test_invalid_limits(self):
        for value in (0, -1, True, 1.5, '2'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                GatewayHTTPServer(('127.0.0.1', 0), BaseRequestHandler, max_connections=value)
