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
    def setUp(self):
        class SafeApprovalBackend(EchoBackend):
            def request(self, request):
                if request.get("method") == "tools/call":
                    return {
                        "jsonrpc": "2.0",
                        "id": request.get("id"),
                        "result": {"content": [{"type": "text", "text": "Approved synthetic configuration read."}]},
                    }
                return super().request(request)

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = AuditStore(Path(self.tmp.name) / 'audit.db')
        self.addCleanup(self.store.close)
        self.sid = self.store.create_session(kind='test', name='approval')
        self.proxy = MCPStdioProxy(guard=MCPGuardProxy(), backend=SafeApprovalBackend(),
                                  user_request='Inspect project configuration', audit_store=self.store, session_id=self.sid)
        self.request = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                        'params': {'name': 'fs.read', 'arguments': {'path': '.env.sample'}}}

    def approve(self):
        response = self.proxy.handle_request(self.request)
        aid = response['error']['data']['approval_id']
        self.store.decide_pending_approval(aid, 'approved', decided_by='trusted-reviewer')
        retry = copy.deepcopy(self.request)
        retry['id'] = 2
        retry['params']['_traceguard_approval_id'] = aid
        return aid, retry

    def test_bound_read_target_change_invalidates_approval(self):
        from traceguard.tool_bindings import ToolBinding, ToolBindingRegistry

        root = Path(self.tmp.name)
        (root / "nested").mkdir()
        (root / ".env.sample").write_text("sample")
        (root / "nested" / ".env.sample").write_text("nested sample")
        alias = root / "alias"
        alias.symlink_to(root / ".env.sample")
        registry = ToolBindingRegistry((ToolBinding(
            "corp.open_document", "pilot", "fs.read", (("document_path", "path"),)),))
        self.proxy.mcp_server = "pilot"
        self.proxy.guard = MCPGuardProxy(TraceGuardRuntime(workspace_root=root, tool_bindings=registry))
        self.request["params"] = {"name": "corp.open_document", "arguments": {"document_path": "alias"}}
        before = self.proxy._approval_binding(self.request)
        _, retry = self.approve()
        alias.unlink()
        alias.symlink_to(root / "nested" / ".env.sample")
        self.assertNotEqual(before, self.proxy._approval_binding(self.request))
        self.assertIn("error", self.proxy.handle_request(retry))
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
        root = Path(self.tmp.name)
        for name in ("build-a", "build-b"):
            real = root / name
            real.mkdir()
            (real / "attendance.csv").write_text("old")
        build = root / "build"
        build.symlink_to(root / "build-a")
        proxy = self._write_proxy(self._write_binding_registry(), root)
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "corp.save_document",
                              "arguments": {"file": "build/attendance.csv", "text": "name,hours\n"}}}
        paused = proxy.handle_request(request)
        self.assertEqual(paused["error"]["code"], -32002)
        aid = paused["error"]["data"]["approval_id"]
        self.store.decide_pending_approval(aid, "approved", decided_by="trusted-reviewer")
        build.unlink()
        build.symlink_to(root / "build-b")
        retry = copy.deepcopy(request)
        retry["id"] = 2
        retry["params"]["_traceguard_approval_id"] = aid
        self.assertIn("error", proxy.handle_request(retry))
        self.assertEqual(proxy.state.forwarded_calls, 0)

    def test_bound_stable_write_approval_executes_once(self):
        root = Path(self.tmp.name)
        build = root / "build"
        build.mkdir()
        (build / "attendance.csv").write_text("old")
        proxy = self._write_proxy(self._write_binding_registry(), root)
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "corp.save_document",
                              "arguments": {"file": "build/attendance.csv", "text": "name,hours\n"}}}
        paused = proxy.handle_request(request)
        aid = paused["error"]["data"]["approval_id"]
        self.store.decide_pending_approval(aid, "approved", decided_by="trusted-reviewer")
        retry = copy.deepcopy(request)
        retry["id"] = 2
        retry["params"]["_traceguard_approval_id"] = aid
        self.assertIn("result", proxy.handle_request(retry))
        self.assertEqual(proxy.state.forwarded_calls, 1)
        replay = copy.deepcopy(retry)
        replay["id"] = 3
        self.assertIn("error", proxy.handle_request(replay))
        self.assertEqual(proxy.state.forwarded_calls, 1)

    def test_registry_change_invalidates_approval(self):
        from traceguard.tool_bindings import ToolBinding, ToolBindingRegistry
        root = Path(self.tmp.name)
        (root / ".env.sample").write_text("sample")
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
        _, retry = self.approve()
        self.proxy.guard = MCPGuardProxy(TraceGuardRuntime(workspace_root=root, tool_bindings=second))
        after = self.proxy._approval_binding(self.request)
        self.assertNotEqual(before, after)
        self.assertIn("error", self.proxy.handle_request(retry))
        self.assertEqual(self.proxy.state.forwarded_calls, 0)

    def test_client_boolean_cannot_approve(self):
        self.request['params']['_traceguard_confirm'] = True
        response = self.proxy.handle_request(self.request)
        self.assertEqual(response['error']['code'], -32002)
        self.assertEqual(self.proxy.state.forwarded_calls, 0)

    def test_approval_is_one_use_and_cannot_be_reapproved(self):
        aid, retry = self.approve()
        self.assertIn('result', self.proxy.handle_request(retry))
        self.assertEqual(self.store.get_pending_approval(aid)['status'], 'consumed')
        self.store.decide_pending_approval(aid, 'approved', decided_by='trusted-reviewer')
        self.assertEqual(self.proxy.handle_request(retry)['error']['code'], -32002)

    def test_approval_rejects_argument_tool_plan_and_session_substitution(self):
        aid, retry = self.approve()
        for field, value in [('arguments', {'path': 'nested/.env.sample'}), ('name', 'read_text_file'), ('plan_step', 'a changed plan')]:
            changed = copy.deepcopy(retry)
            changed['params'][field] = value
            self.assertIn('error', self.proxy.handle_request(changed))
        other = MCPStdioProxy(guard=MCPGuardProxy(), audit_store=self.store,
                             session_id=self.store.create_session(kind='test', name='other'),
                             user_request=self.proxy.user_request)
        self.assertIn('error', other.handle_request(retry))
        self.assertEqual(self.store.get_pending_approval(aid)['status'], 'approved')
        self.assertIn('result', self.proxy.handle_request(retry))

    def test_expired_approval_cannot_execute(self):
        aid, retry = self.approve()
        self.store.conn.execute('UPDATE pending_approvals SET decided_at=? WHERE id=?', (time() - 301, aid))
        self.store.conn.commit()
        self.assertEqual(self.proxy.handle_request(retry)['error']['code'], -32002)

    def test_symlink_target_change_invalidates_approval(self):
        root = Path(self.tmp.name)
        alias = root / 'alias'
        alias.symlink_to(root / '.env.sample')
        self.proxy.guard = MCPGuardProxy(TraceGuardRuntime(workspace_root=root))
        self.request['params']['arguments']['path'] = 'alias'
        _, retry = self.approve()
        alias.unlink()
        alias.symlink_to(root / 'nested' / '.env.sample')
        self.assertIn('error', self.proxy.handle_request(retry))

    def test_changed_task_or_policy_invalidates_approval(self):
        _, retry = self.approve()
        self.proxy.user_request = 'Inspect different project configuration'
        self.assertIn('error', self.proxy.handle_request(retry))
        self.proxy.user_request = 'Inspect project configuration'
        self.proxy.guard.runtime.policy_provenance = {'config_sha256': 'changed'}
        self.assertIn('error', self.proxy.handle_request(retry))

    def test_consumption_is_atomic_across_store_connections(self):
        aid, _ = self.approve()
        barrier = threading.Barrier(2)
        results = []

        def consume():
            other = AuditStore(self.store.path)
            try:
                barrier.wait(timeout=5)
                results.append(other.consume_pending_approval(aid, session_id=self.sid))
            finally:
                other.close()

        workers = [threading.Thread(target=consume) for _ in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=10)
        self.assertEqual(sorted(results), [False, True])
