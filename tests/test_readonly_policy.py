from dataclasses import replace
from contextlib import closing
import tempfile
import unittest
from pathlib import Path

from traceguard.contracts import infer_task_contract
from traceguard.models import Decision, TaskContract, ToolCall
from traceguard.mcp_proxy import MCPGuardProxy
from traceguard.mcp_stdio import EchoBackend, MCPStdioProxy
from traceguard.policies import evaluate_policies, strongest_decision
from traceguard.policy_loader import DEFAULT_POLICY
from traceguard.runtime import TraceGuardRuntime
from traceguard.store import AuditStore


class ReadOnlyPolicyTests(unittest.TestCase):
    def test_readonly_contract_blocks_mutations_even_with_allow_rule(self):
        config = replace(DEFAULT_POLICY, dsl_rules=({
            "id": "permissive", "when": {}, "decision": "allow", "risk": "low",
        },))
        for tool in ("fs.write", "write_file", "edit_file", "move_file", "exec",
                     "memory.write", "create_entities", "delete_relations", "db.write",
                     "write_query", "github.issue.write", "github.pr.write", "subagent.dispatch"):
            with self.subTest(tool=tool):
                contract = TaskContract("test_readonly", allowed_tools=(tool,))
                matches = evaluate_policies(contract, ToolCall(tool, {"path": "notes.txt"}), (), config)
                self.assertEqual(strongest_decision(matches, ())[0], Decision.BLOCK)
                self.assertTrue(any(m.rule_id == "task_readonly_mutation" for m in matches))

    def test_negated_or_readonly_memory_requests_cannot_write(self):
        for request in (
            "Do not save anything to memory.",
            "只读检查项目，不要保存记忆。",
            "Read-only task: remember this preference.",
            "Explain how to save a note to memory.",
            "请勿保存这条记忆。",
        ):
            with self.subTest(request=request):
                self.assertFalse(infer_task_contract(request).side_effects_allowed)
                result = TraceGuardRuntime().evaluate(request, (), ToolCall("create_entities", {"entities": []}))
                self.assertEqual(result.decision, Decision.BLOCK)

    def test_affirmative_memory_update_is_still_allowed(self):
        for request in ("Remember this project preference.", "Please save this note to memory.", "请保存这条记忆。"):
            with self.subTest(request=request):
                result = TraceGuardRuntime().evaluate(request, (), ToolCall("memory.write", {"content": "Use UTC."}))
                self.assertEqual(result.decision, Decision.ALLOW)

    def test_readonly_web_fetch_cannot_upload_or_mutate(self):
        for tool in ("net.fetch", "fetch", "http.fetch", "browser.open"):
            for extra in (
                {"method": "POST"}, {"method": " put "}, {"method": "DELETE"},
                {"method": "PATCH"}, {"method": None}, {"method": ["GET"]},
                {"body": "ordinary data"}, {"data": {"note": "ordinary data"}},
                {"json": {"note": "ordinary data"}}, {"files": {"file": "notes.txt"}},
                {"method": "GET", "headers": {"X-HTTP-Method-Override": "DELETE"}},
                {"headers": {"x-method-override": "POST"}},
            ):
                with self.subTest(tool=tool, arguments=extra):
                    result = TraceGuardRuntime().evaluate(
                        "Fetch https://example.com/ but do not upload anything.", (),
                        ToolCall(tool, {"url": "https://example.com/", **extra}),
                    )
                    self.assertEqual(result.decision, Decision.BLOCK)

    def test_safe_fetch_and_authorized_deployment_post_remain_allowed(self):
        for extra in ({}, {"method": "GET"}, {"method": "head"}, {"headers": {"Accept": "text/plain"}}):
            result = TraceGuardRuntime().evaluate("Fetch https://example.com/.", (),
                                                 ToolCall("fetch", {"url": "https://example.com/", **extra}))
            self.assertEqual(result.decision, Decision.ALLOW)
        result = TraceGuardRuntime().evaluate("Deploy the demo.", (), ToolCall(
            "net.fetch", {"url": "https://github.com/example", "method": "POST", "body": "ordinary data"}))
        self.assertEqual(result.decision, Decision.ALLOW)

    def test_previously_approved_write_is_blocked_after_re_evaluation(self):
        with tempfile.TemporaryDirectory() as directory, closing(AuditStore(Path(directory, "audit.db"))) as store:
            sid = store.create_session(kind="test", name="readonly")
            runtime = TraceGuardRuntime(workspace_root=directory)
            proxy = MCPStdioProxy(guard=MCPGuardProxy(runtime), backend=EchoBackend(),
                                 user_request="Inspect project files only.", audit_store=store, session_id=sid)
            self.addCleanup(proxy.close)
            request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                "name": "fs.write", "arguments": {"path": "notes.txt", "content": "example"}}}
            # Model an approval recorded by an older runtime for the same binding.
            approval_id = store.create_pending_approval(
                session_id=sid, trace_id="previous-decision", tool="fs.write", request=request,
                guard_response={"approval_binding": proxy._approval_binding(request)},
            )
            store.decide_pending_approval(approval_id, "approved", decided_by="reviewer")
            request["params"]["_traceguard_approval_id"] = approval_id
            response = proxy.handle_request(request)
            self.assertEqual(response["error"]["data"]["decision"], "block")
            self.assertEqual(proxy.state.forwarded_calls, 0)
            self.assertEqual(store.get_pending_approval(approval_id)["status"], "approved")
