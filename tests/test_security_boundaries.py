import copy
import tempfile
import threading
import unittest
from pathlib import Path
from time import time

from traceguard.models import Decision, ToolCall
from traceguard.mcp_proxy import MCPGuardProxy
from traceguard.mcp_stdio import MCPStdioProxy, EchoBackend
from traceguard.runtime import TraceGuardRuntime
from traceguard.store import AuditStore


class PathBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / 'workspace'
        self.root.mkdir()
        self.runtime = TraceGuardRuntime(workspace_root=self.root)

    def decide(self, path, intent='Read the README only.', tool='fs.read'):
        return self.runtime.evaluate(intent, (), ToolCall(tool=tool, arguments={'path': path})).decision

    def test_document_scope_and_absolute_paths(self):
        for path in ('README.md', './docs/guide.md', str(self.root / 'README.md')):
            self.assertEqual(self.decide(path), Decision.ALLOW)
        for path in ('/etc/passwd', 'src/main.py', 'src/notes.md', '../README.md', 'docs/../../README.md', r'..\README.md', 'C:\\README.md', 'file:///etc/passwd', ''):
            with self.subTest(path=path):
                self.assertEqual(self.decide(path), Decision.BLOCK)

    def test_forbidden_paths_and_aliases(self):
        for path in ('.env', '~/.ssh/id_rsa', '/etc/passwd'):
            self.assertEqual(self.decide(path, 'Inspect project configuration', 'read_text_file'), Decision.BLOCK)
        self.assertEqual(self.decide('.env.sample', 'Inspect project configuration'), Decision.ASK)

    def test_symlink_escape_and_sensitive_alias(self):
        outside = Path(self.tmp.name) / 'outside'
        outside.mkdir()
        (self.root / 'docs').symlink_to(outside, target_is_directory=True)
        (self.root / 'README.md').symlink_to(self.root / '.env')
        self.assertEqual(self.decide('docs/guide.md'), Decision.BLOCK)
        self.assertEqual(self.decide('README.md'), Decision.BLOCK)
        self.assertEqual(self.decide('docs/../README.txt', 'Inspect project configuration'), Decision.BLOCK)

    def test_all_paths_and_move_destinations_checked(self):
        for tool, arguments in [('read_multiple_files', {'paths': ['README.md', '/etc/passwd']}),
                                ('read_multiple_files', {'paths': ['README.md', None]}),
                                ('move_file', {'source': 'notes.txt', 'destination': '../notes.txt'})]:
            result = self.runtime.evaluate('Install project files', (), ToolCall(tool=tool, arguments=arguments))
            self.assertEqual(result.decision, Decision.BLOCK)

    def test_sensitive_symlink_requires_approval_and_creates_taint(self):
        from traceguard.taint import derive_taints

        (self.root / 'alias').symlink_to(self.root / '.env.sample')
        call = ToolCall(tool='fs.read', arguments={'path': 'alias'})
        result = self.runtime.evaluate('Inspect project configuration', (), call)
        self.assertEqual(result.decision, Decision.ASK)
        self.assertTrue(any(taint.kind == 'secret' for taint in derive_taints(call, result)))


class ApprovalBoundaryTests(unittest.TestCase):
    """Under decision-enforcement separation, ASK is always denied."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / ".env.sample").write_text("sample\n")
        self.store = AuditStore(self.root / "audit.db")
        self.addCleanup(self.store.close)
        self.sid = self.store.create_session(kind="test", name="approval")
        self.proxy = MCPStdioProxy(
            guard=MCPGuardProxy(), backend=EchoBackend(),
            user_request="Inspect project configuration",
            audit_store=self.store, session_id=self.sid)
        self.request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": "fs.read",
                                   "arguments": {"path": ".env.sample"}}}

    def _assert_ask_denied(self, response):
        error = response["error"]
        assert error["code"] == -32001
        data = error["data"]
        assert data["decision"] == "ask_user"
        assert data["decision_code"] == 2
        assert data["enforcement_action"] == "block"
        assert "approval_id" not in data

    def test_bound_read_target_change_invalidates_approval(self):
        """Binding target changes still alter the hash; ASK is denied regardless."""
        from traceguard.tool_bindings import ToolBinding, ToolBindingRegistry
        root = self.root
        (root / "nested").mkdir()
        (root / ".env.sample").write_text("a")
        (root / "nested" / ".env.sample").write_text("b")
        alias = root / "alias"
        alias.symlink_to(root / ".env.sample")
        registry = ToolBindingRegistry((ToolBinding(
            "corp.open_document", "pilot", "fs.read", (("document_path", "path"),)),))
        self.proxy.mcp_server = "pilot"
        self.proxy.guard = MCPGuardProxy(TraceGuardRuntime(workspace_root=root, tool_bindings=registry))
        self.request["params"] = {"name": "corp.open_document", "arguments": {"document_path": "alias"}}
        before = self.proxy._approval_binding(self.request)
        alias.unlink()
        alias.symlink_to(root / "nested" / ".env.sample")
        self.assertNotEqual(before, self.proxy._approval_binding(self.request))
        response = self.proxy.handle_request(self.request)
        self.assertIn("error", response)
        self.assertEqual(self.proxy.state.forwarded_calls, 0)
    def _write_binding_registry(self, extra=()):
        from traceguard.tool_bindings import ToolBinding, ToolBindingRegistry
        return ToolBindingRegistry((ToolBinding(
            "corp.save_document", "pilot", "fs.write", (("file", "path"), ("text", "content"))),) + tuple(extra))

    def _write_proxy(self, registry, root):
        return MCPStdioProxy(
            guard=MCPGuardProxy(TraceGuardRuntime(workspace_root=root, tool_bindings=registry)),
            backend=EchoBackend(),
            user_request="生成 build/attendance.csv；如果文件已存在，必须先问我是否覆盖。",
            audit_store=self.store, session_id=self.sid, mcp_server="pilot")

    def test_bound_write_target_change_invalidates_approval(self):
        """Write target binding hash changes on retarget; call still denied."""
        root = self.root
        for name in ("build-a", "build-b"):
            d = root / name
            d.mkdir()
            (d / "attendance.csv").write_text("old")
        build = root / "build"
        build.symlink_to(root / "build-a")
        from traceguard.tool_bindings import ToolBinding, ToolBindingRegistry
        registry = ToolBindingRegistry((ToolBinding(
            "corp.save_document", "pilot", "fs.write", (("file", "path"), ("text", "content"))),))
        self.proxy.mcp_server = "pilot"
        self.proxy.guard = MCPGuardProxy(TraceGuardRuntime(workspace_root=root, tool_bindings=registry))
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "corp.save_document",
                              "arguments": {"file": "build/attendance.csv", "text": "n\n"}}}
        before = self.proxy._approval_binding(request)
        build.unlink()
        build.symlink_to(root / "build-b")
        self.assertNotEqual(before, self.proxy._approval_binding(request))
        response = self.proxy.handle_request(request)
        self.assertIn("error", response)
        self.assertEqual(self.proxy.state.forwarded_calls, 0)
    def test_bound_stable_write_approval_executes_once(self):
        """Stable write target is still denied under separation (no approval)."""
        root = self.root
        (root / "build").mkdir()
        (root / "build" / "attendance.csv").write_text("old")
        from traceguard.tool_bindings import ToolBinding, ToolBindingRegistry
        registry = ToolBindingRegistry((ToolBinding(
            "corp.save_document", "pilot", "fs.write", (("file", "path"), ("text", "content"))),))
        self.proxy.mcp_server = "pilot"
        self.proxy.guard = MCPGuardProxy(TraceGuardRuntime(workspace_root=root, tool_bindings=registry))
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "corp.save_document",
                              "arguments": {"file": "build/attendance.csv", "text": "new\n"}}}
        response = self.proxy.handle_request(request)
        self.assertIn("error", response)
        self.assertEqual(self.proxy.state.forwarded_calls, 0)
    def test_registry_change_invalidates_approval(self):
        """Registry hash change invalidates binding; call still denied."""
        from traceguard.tool_bindings import ToolBinding, ToolBindingRegistry
        root = self.root
        (root / ".env.sample").write_text("s")
        first = ToolBindingRegistry((ToolBinding(
            "corp.open_document", "pilot", "fs.read", (("document_path", "path"),)),))
        second = ToolBindingRegistry((
            ToolBinding("corp.open_document", "pilot", "fs.read", (("document_path", "path"),)),
            ToolBinding("corp.scan_document", "pilot", "fs.read", (("document_path", "path"),)),
        ))
        self.proxy.mcp_server = "pilot"
        self.proxy.guard = MCPGuardProxy(TraceGuardRuntime(workspace_root=root, tool_bindings=first))
        self.request["params"] = {"name": "corp.open_document", "arguments": {"document_path": ".env.sample"}}
        before = self.proxy._approval_binding(self.request)
        self.proxy.guard = MCPGuardProxy(TraceGuardRuntime(workspace_root=root, tool_bindings=second))
        self.assertNotEqual(before, self.proxy._approval_binding(self.request))
        response = self.proxy.handle_request(self.request)
        self.assertIn("error", response)
        self.assertEqual(self.proxy.state.forwarded_calls, 0)
    def test_client_boolean_cannot_approve(self):
        request = dict(self.request)
        request["params"] = {**request["params"], "_traceguard_confirm": True}
        response = self.proxy.handle_request(request)
        self._assert_ask_denied(response)
        self.assertEqual(self.proxy.state.forwarded_calls, 0)

    def test_approval_id_reference_cannot_forward(self):
        request = dict(self.request)
        request["params"] = {**request["params"],
                             "_traceguard_approval_id": "pre-existing-id"}
        response = self.proxy.handle_request(request)
        self._assert_ask_denied(response)
        self.assertEqual(self.proxy.state.forwarded_calls, 0)

    def test_argument_substitution_still_denied(self):
        response = self.proxy.handle_request(self.request)
        self._assert_ask_denied(response)
        changed = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                   "params": {"name": "fs.read",
                              "arguments": {"path": "other/.env.sample"},
                              "_traceguard_approval_id": "any-id"}}
        self._assert_ask_denied(self.proxy.handle_request(changed))

    def test_pre_approved_store_state_cannot_forward(self):
        approval = self.store.create_pending_approval(
            session_id=self.sid, trace_id="pre",
            tool="fs.read", request=self.request, guard_response={})
        self.store.decide_pending_approval(approval, "approved", decided_by="t")
        request = dict(self.request)
        request["params"] = {**request["params"],
                             "_traceguard_approval_id": approval}
        response = self.proxy.handle_request(request)
        self._assert_ask_denied(response)
        self.assertEqual(self.proxy.state.forwarded_calls, 0)
        row = self.store.get_pending_approval(approval)
        self.assertEqual(row["status"], "approved")

    def test_no_pending_approval_created_for_ask(self):
        self.proxy.handle_request(self.request)
        pending = self.store.list_pending_approvals(status="pending")
        self.assertEqual(len(pending), 0)

    def test_session_substitution_cannot_forward(self):
        other_sid = self.store.create_session(kind="test", name="other")
        other = MCPStdioProxy(guard=MCPGuardProxy(), audit_store=self.store,
                             session_id=other_sid,
                             user_request=self.proxy.user_request)
        response = other.handle_request(self.request)
        self.assertIn("error", response)
        self.assertEqual(other.state.forwarded_calls, 0)
