"""Opt-in durability check against the pinned official MCP filesystem server."""
from __future__ import annotations

import hashlib
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from traceguard.mcp_proxy import MCPGuardProxy
from traceguard.mcp_stdio import MCPStdioProxy, ProcessBackend, StdioProxyState
from traceguard.persistent_circuit import PersistentCircuitStore
from traceguard.runtime import TraceGuardRuntime
from traceguard.models import ToolCall
from traceguard.task_scope import TaskScope
from traceguard.store import AuditStore
from traceguard.tracing import TraceRecorder


def _close_backends(backends):
    for backend in reversed(backends):
        try:
            backend.close()
        except Exception:
            pass


class BackendCleanupTests(unittest.TestCase):
    def test_close_failure_does_not_skip_remaining_backends(self):
        closed = []

        class Backend:
            def __init__(self, name, fail=False):
                self.name = name
                self.fail = fail

            def close(self):
                closed.append(self.name)
                if self.fail:
                    raise OSError("synthetic close failure")

        _close_backends([Backend("first"), Backend("second", fail=True)])
        self.assertEqual(closed, ["second", "first"])


class FaultStore(AuditStore):
    """Audit DB test double that fails only after a real backend write succeeds."""

    fail_writes = False

    def add_event(self, session_id, event):
        if self.fail_writes:
            raise OSError("synthetic audit failure after confirmed filesystem write")
        return super().add_event(session_id, event)


@unittest.skipUnless(
    os.environ.get("TRACEGUARD_RUN_LIVE_MCP_TESTS") == "1",
    "set TRACEGUARD_RUN_LIVE_MCP_TESTS=1 to start the pinned live MCP server",
)
class PersistentCircuitLiveMCPTests(unittest.TestCase):
    def test_audit_failure_after_real_write_survives_proxy_restart(self):
        npx = shutil.which("npx")
        if not npx:
            self.skipTest("npx is required for the live MCP filesystem test")

        expected_content = "first write confirmed before audit failure\n"
        with tempfile.TemporaryDirectory(prefix="traceguard-live-mcp-") as tmp:
            root = Path(tmp)
            workspace = root / "workspace"
            workspace.mkdir(mode=0o700)
            audit_path = root / "audit.sqlite3"
            circuit_dir = root / "circuits"
            first_target = workspace / "first.txt"
            second_target = workspace / "second.txt"
            audit = FaultStore(audit_path)
            self.addCleanup(audit.close)
            session_id = audit.create_session(
                kind="mcp_stdio", name="live-persistent-circuit",
                user_request="Write first.txt with the requested content to verify the isolated filesystem backend.",
            )
            circuit_store = PersistentCircuitStore(audit_path, state_dir=circuit_dir)
            database_identity = audit_path.resolve().as_uri()
            backend_identity = "mcp+stdio://official-filesystem-live-test"
            total_confirmed_writes = []
            live_backends = []
            user_request = "Write first.txt with the requested content to verify the isolated filesystem backend."
            first_arguments = {"path": "first.txt", "content": expected_content}
            first_call = ToolCall(tool="write_file", arguments=first_arguments, agent_id="main-agent", mcp_server="filesystem")
            first_scope = TaskScope.for_call(user_request, first_call, workspace, state="authorized")

            def make_proxy(proxy_session_id):
                runtime = TraceGuardRuntime(
                    recorder=TraceRecorder(audit_store=audit, session_id=proxy_session_id),
                    workspace_root=workspace,
                    semantic_enabled=False,
                    context_enabled=False,
                    task_scopes=(first_scope,),
                )
                backend = ProcessBackend(
                    [npx, "-y", "@modelcontextprotocol/server-filesystem@2026.7.10", str(workspace)],
                    response_timeout_seconds=30,
                    suppress_stderr=True,
                )
                original_request = backend.request

                def counted_request(request):
                    response = original_request(request)
                    if request.get("method") == "tools/call" and isinstance(response, dict):
                        result = response.get("result")
                        if isinstance(result, dict) and not result.get("isError") and "error" not in response:
                            total_confirmed_writes.append(request.get("params", {}).get("name"))
                            audit.fail_writes = True
                    return response

                backend.request = counted_request
                live_backends.append(backend)
                proxy = MCPStdioProxy(
                    guard=MCPGuardProxy(runtime),
                    backend=backend,
                    user_request=user_request,
                    mcp_server="filesystem",
                    state=StdioProxyState(),
                    audit_store=audit,
                    session_id=proxy_session_id,
                    persistent_circuit_store=circuit_store,
                    database_identity=database_identity,
                    backend_identity=backend_identity,
                )
                return proxy, backend

            try:
                first_proxy, first_backend = make_proxy(session_id)
                first = first_proxy.handle_request({
                    "jsonrpc": "2.0", "id": "first-write", "method": "tools/call",
                    "params": {"name": "write_file", "arguments": {
                        "path": "first.txt", "content": expected_content,
                    }},
                })
                self.assertEqual(first.get("error", {}).get("data", {}).get("execution_status"), "audit_failed_after_backend_execution", repr(first))
                self.assertTrue(first_target.is_file(), "the official server must confirm and materialize the first write")
                self.assertEqual(hashlib.sha256(first_target.read_bytes()).hexdigest(), hashlib.sha256(expected_content.encode()).hexdigest())
                self.assertEqual(total_confirmed_writes, ["write_file"])

                # Recreate the process, proxy, per-session memory, and state object.
                restarted_session_id = audit.create_session(
                    kind="mcp_stdio", name="live-persistent-circuit-restarted",
                    user_request=user_request,
                )
                second_proxy, second_backend = make_proxy(restarted_session_id)
                second = second_proxy.handle_request({
                    "jsonrpc": "2.0", "id": "second-write", "method": "tools/call",
                    "params": {"name": "write_file", "arguments": {
                        "path": "second.txt", "content": "must remain absent\n",
                    }},
                })
                self.assertEqual(second["error"]["data"]["execution_status"], "session_blocked_after_audit_failure")
                self.assertFalse(second_target.exists())
                self.assertEqual(total_confirmed_writes, ["write_file"])
            finally:
                _close_backends(live_backends)


if __name__ == "__main__":
    unittest.main()
