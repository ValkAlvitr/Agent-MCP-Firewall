import json
import queue
import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib.error import URLError
from urllib.request import Request, urlopen


class FakeBackend:
    def __init__(self, *_args, **_kwargs):
        self.closed = False

    def request(self, request):
        if request.get("method") == "tools/list":
            return {"jsonrpc": "2.0", "id": request["id"], "result": {"tools": []}}
        return {"jsonrpc": "2.0", "id": request.get("id"), "result": {}}

    def close(self):
        self.closed = True


class GatewayHTTPTests(unittest.TestCase):
    def test_bounded_resource_pool_reuses_and_rejects_when_exhausted(self):
        from traceguard.gateway_http import BoundedResourcePool
        created = []
        pool = BoundedResourcePool(lambda: created.append(object()) or created[-1], size=1)
        first = pool.borrow()
        with self.assertRaises(queue.Empty):
            pool.borrow(timeout=0)
        pool.release(first)
        self.assertIs(pool.borrow(), first)
    def test_gateway_server_enables_reuse_port_for_multiprocess_workers(self):
        from traceguard.gateway_http import GatewayHTTPServer
        self.assertTrue(GatewayHTTPServer.allow_reuse_port)
    def setUp(self):
        from traceguard.gateway_http import build_gateway_handler

        handler = build_gateway_handler(
            endpoint="http://backend.invalid/mcp",
            policy_path="policies/default.yaml",
            backend_factory=FakeBackend,
        )
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_health_and_tools_list_are_served_over_http(self):
        with urlopen(self.base_url + "/health", timeout=2) as response:
            self.assertEqual(json.loads(response.read()), {"ok": True})

        request = Request(
            self.base_url + "/mcp",
            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(request, timeout=2) as response:
            payload = json.loads(response.read())

        self.assertEqual(payload["id"], 1)
        self.assertEqual(payload["result"]["tools"], [])

    def test_releases_audit_resource_when_backend_acquisition_fails(self):
        from traceguard.gateway_http import build_gateway_handler

        released = []
        store = object()

        def audit_session():
            return store, "session-1", False, True, released.append

        def unavailable_backend(*_args, **_kwargs):
            raise queue.Empty()

        handler = build_gateway_handler(
            endpoint="http://backend.invalid/mcp",
            policy_path="policies/default.yaml",
            audit_session=audit_session,
            backend_factory=unavailable_backend,
        )
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            request = Request(
                f"http://127.0.0.1:{server.server_address[1]}/mcp",
                data=b'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}',
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises((URLError, ConnectionError)):
                urlopen(request, timeout=2)
            self.assertEqual(released, [store])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
