import unittest
from unittest.mock import patch

from traceguard.mcp_ecosystem import _backend_for_target


class MCPEcosystemBackendTests(unittest.TestCase):
    @patch("traceguard.mcp_ecosystem.ProcessBackend")
    def test_stdio_target_passes_process_isolation_flags(self, backend) -> None:
        _backend_for_target(
            {
                "transport": "stdio",
                "command": "server",
                "args": ["--stdio"],
                "env": {"TOKEN": "secret"},
                "inherit_env": False,
                "suppress_stderr": True,
            }
        )

        backend.assert_called_once_with(
            ["server", "--stdio"],
            env={"TOKEN": "secret"},
            response_timeout_seconds=30.0,
            inherit_env=False,
            suppress_stderr=True,
        )

    @patch("traceguard.mcp_ecosystem.ProcessBackend")
    def test_stdio_target_keeps_default_process_behavior(self, backend) -> None:
        _backend_for_target({"transport": "stdio", "command": "server"})

        backend.assert_called_once_with(
            ["server"],
            env={},
            response_timeout_seconds=30.0,
            inherit_env=True,
            suppress_stderr=False,
        )


if __name__ == "__main__":
    unittest.main()
