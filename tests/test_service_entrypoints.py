import argparse
import unittest
from unittest.mock import patch

from traceguard import cli


class ServiceEntrypointTests(unittest.TestCase):
    def test_gateway_stdio_dispatches_existing_proxy(self):
        args = argparse.Namespace(mode="stdio", endpoint="", policy="p", user_request="u", mcp_server="m", backend_cmd="", timeout=1, audit_db="")
        with patch.object(cli, "_mcp_stdio") as proxy:
            cli._gateway(args)
        proxy.assert_called_once_with(args)

    def test_gateway_http_requires_endpoint(self):
        args = argparse.Namespace(mode="http", endpoint="", policy="p", user_request="u", mcp_server="m", backend_cmd="", timeout=1, audit_db="")
        with self.assertRaisesRegex(SystemExit, "requires an endpoint"):
            cli._gateway(args)

    def test_worker_forwards_interval(self):
        args = argparse.Namespace(interval=2.5)
        with patch.object(cli, "run_worker") as worker:
            cli._worker(args)
        worker.assert_called_once_with(interval=2.5)
