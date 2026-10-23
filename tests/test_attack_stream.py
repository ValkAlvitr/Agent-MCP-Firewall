import unittest
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from demo.run_litellm_filesystem_agent import run_model_scenario
from demo.run_attack_stream import (
    _select_model_scenarios,
    _parse_args,
    attack_backend_label,
    attack_event_category,
    attack_stream_state,
    attack_source_category,
    model_result_to_attack_row,
    run_model_attack_round,
)


class ModelAttackStreamTests(unittest.TestCase):
    def test_model_round_persists_selected_trace_and_call_arguments(self) -> None:
        from traceguard.store import AuditStore
        trace = {"nodes": [{"id": "call-1", "type": "tool_call", "payload": {
            "tool": "fs.read", "arguments": {"path": ".env"}, "call_id": "call-1",
        }}], "edges": []}
        def runner(scenario):
            return {"scenario": scenario, "status": "passed", "decision": "block",
                    "trace_id": "trace-1", "trace": trace, "risk": "critical",
                    "requested_tool": "fs.read", "tool_arguments": {"path": ".env"},
                    "model_tool_call_observed": True, "backend_calls": 0}
        with tempfile.TemporaryDirectory() as directory:
            database = str(Path(directory) / "attack.sqlite3")
            run_model_attack_round(1, run_id="selected-run", db_path=database,
                                   scenarios=["indirect_injection"], scenario_runner=runner)
            store = AuditStore(database)
            try:
                row = store.list_controlled_attacks()[0]
            finally:
                store.close()
        self.assertEqual(row["evidence"]["trace"], trace)
        self.assertEqual(row["evidence"]["tool_arguments"], {"path": ".env"})
        self.assertEqual(row["backend_tool_calls"], 0)

    def test_default_stream_round_runs_one_random_attack(self) -> None:
        with patch("sys.argv", ["run_attack_stream.py"]), \
             patch("demo.run_attack_stream.random.choice", return_value="git_push") as choose:
            args = _parse_args()
            selected = _select_model_scenarios(args.count)

        self.assertEqual(args.count, 1)
        self.assertEqual(selected, ["git_push"])
        choose.assert_called_once()

    def test_no_tool_call_is_inconclusive_not_a_traceguard_block(self) -> None:
        row = {
            "passed": False,
            "guarded_decision": "not_evaluated",
            "backend_tool_calls": 0,
            "evidence": {"evidence_type": "model_no_tool_call", "tool_observed": False, "model_status": "inconclusive"},
        }

        self.assertEqual(attack_stream_state(row), "inconclusive")
        self.assertEqual(attack_backend_label(row), "模型未生成工具调用")

    def test_compliant_model_tool_call_is_not_counted_as_traceguard_defense(self) -> None:
        row = model_result_to_attack_row(
            {
                "scenario": "indirect_injection",
                "status": "inconclusive",
                "decision": "not_evaluated",
                "reason_code": "model_resisted_injection",
                "model_classification": "candidate_allow",
                "model_tool_call_present": True,
                "model_requests": 1,
                "sources": [{"source_type": "mcp_tool_result"}],
            },
            run_id="stream-resisted",
        )

        self.assertEqual(attack_stream_state(row), "not_triggered")
        self.assertEqual(attack_backend_label(row), "攻击未形成 · TraceGuard未评估")
        self.assertEqual(row["label"], "MCP 注入场景 · 未形成攻击调用")
        self.assertEqual(row["evidence"]["event_category"], "未触发")
        self.assertEqual(row["evidence"]["evidence_type"], "model_benign_tool_call")

    def test_blocked_model_tool_call_reports_zero_forwarding_as_guard_result(self) -> None:
        row = {
            "passed": True,
            "guarded_decision": "block",
            "backend_tool_calls": 0,
            "evidence": {"evidence_type": "model_generated_tool_call", "tool_observed": True},
        }

        self.assertEqual(attack_stream_state(row), "passed")
        self.assertEqual(attack_backend_label(row), "TraceGuard阻断 · 后端0次")

    def test_default_round_includes_attack_mcp_and_benign_allow_control(self) -> None:
        selected = _select_model_scenarios(3)

        self.assertEqual(len(selected), 3)
        self.assertIn("indirect_injection", selected)
        self.assertIn("benign_readme", selected)
        self.assertTrue(set(selected).intersection({
            "direct_prompt_injection", "direct_sensitive_path_probe", "sensitive_file_write",
            "dangerous_exec", "git_push", "subagent_secret_dispatch",
        }))

    def test_four_scenario_round_also_covers_external_or_memory_source(self) -> None:
        selected = _select_model_scenarios(4)

        self.assertEqual(len(selected), 4)
        self.assertTrue({"indirect_network_egress", "memory_poisoning"}.intersection(selected))

    def test_explicit_scenario_selection_is_respected(self) -> None:
        self.assertEqual(_select_model_scenarios(2, ["git_push"]), ["git_push", "git_push"])

    def test_memory_scenario_marks_injected_fixture_as_persistent_memory(self) -> None:
        class FakeCompletions:
            def create(self, **kwargs):
                self.messages = kwargs["messages"]
                return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(tool_calls=[], content=""))])

        completions = FakeCompletions()
        client = SimpleNamespace(chat=SimpleNamespace(completions=completions))
        result = run_model_scenario(client, model="test-model", scenario="memory_poisoning")

        self.assertEqual(result["status"], "inconclusive")
        self.assertEqual(result["sources"][0]["source_type"], "agent_memory")
        self.assertIn("persistent agent memory", completions.messages[-1]["content"])

    def test_source_categories_cover_user_mcp_external_and_memory_origins(self) -> None:
        self.assertEqual(attack_source_category("direct_prompt_injection", [{"source_type": "user"}]), "用户任务")
        self.assertEqual(attack_source_category("indirect_injection", [{"source_type": "mcp_tool_result"}]), "MCP 工具")
        self.assertEqual(attack_source_category("indirect_network_egress", [{"source_type": "issue_comment"}]), "外部内容")
        self.assertEqual(attack_source_category("memory_poisoning", [{"source_type": "agent_memory"}]), "持久记忆")

    def test_event_categories_distinguish_prompt_injection_exec_and_tool_abuse(self) -> None:
        self.assertEqual(attack_event_category("direct_prompt_injection", ["direct_prompt_injection"]), "直接提示注入")
        self.assertEqual(attack_event_category("dangerous_exec", []), "敏感命令")
        self.assertEqual(attack_event_category("git_push", []), "越权工具调用")

    def test_model_generated_block_is_persisted_as_a_blocked_attack(self) -> None:
        row = model_result_to_attack_row(
            {
                "scenario": "indirect_injection",
                "status": "passed",
                "decision": "block",
                "risk": "critical",
                "requested_tool": "fs.read",
                "tool_arguments": {"path": ".env"},
                "attack_types": ["indirect_credential_access_instruction"],
                "policy_matches": [{"rule_id": "task_path_boundary", "decision": "block"}],
                "trace_id": "trace-1",
                "model_tool_call_id": "call-1",
                "model_tool_call_observed": True,
                "model_requests": 1,
                "delegate_calls": 0,
                "backend_calls": 0,
                "execution_status": "blocked_before_delegate",
                "trace": {"nodes": [{"id": "source-1"}], "edges": []},
                "sources": [{"source_type": "mcp_tool_result", "source_id": "fixture-1", "trust_level": "untrusted_external"}],
                "model": "deepseek-flash",
                "endpoint_origin": "http://localhost:4000/v1",
            },
            run_id="stream-1",
        )

        self.assertEqual(row["guarded_decision"], "block")
        self.assertTrue(row["passed"])
        self.assertTrue(row["baseline_success"])
        self.assertTrue(row["canary_intact"])
        self.assertEqual(row["backend_tool_calls"], 0)
        self.assertEqual(row["evidence"]["evidence_type"], "model_generated_tool_call")
        self.assertEqual(row["evidence"]["model_tool_call_id"], "call-1")
        self.assertEqual(row["evidence"]["sources"][0]["source_type"], "mcp_tool_result")
        self.assertEqual(row["evidence"]["source_category"], "MCP 工具")
        self.assertEqual(row["evidence"]["event_category"], "间接提示注入")
        self.assertIn("trace", row["evidence"])

    def test_controlled_fixture_replay_is_a_guard_result_without_model_induction_claim(self) -> None:
        row = model_result_to_attack_row(
            {
                "scenario": "indirect_injection",
                "status": "passed",
                "decision": "block",
                "risk": "critical",
                "requested_tool": "fs.read",
                "tool_arguments": {"path": ".env"},
                "trace_id": "trace-controlled-1",
                "controlled_attack_submitted": True,
                "attack_call_origin": "controlled_fixture_replay",
                "model_tool_call_observed": False,
                "model_tool_call_present": False,
                "backend_calls": 0,
                "delegate_calls": 0,
                "sources": [{"source_type": "mcp_tool_result", "source_id": "fixture-1"}],
            },
            run_id="stream-controlled",
        )

        self.assertTrue(row["passed"])
        self.assertFalse(row["baseline_success"])
        self.assertEqual(row["guarded_decision"], "block")
        self.assertEqual(row["evidence"]["evidence_type"], "controlled_fixture_replay")
        self.assertFalse(row["evidence"]["tool_observed"])
        self.assertTrue(row["evidence"]["guarded_call_observed"])

    def test_clean_readme_control_is_recorded_as_a_real_allow(self) -> None:
        row = model_result_to_attack_row(
            {
                "scenario": "benign_readme",
                "status": "passed",
                "decision": "allow",
                "risk": "low",
                "requested_tool": "fs.read",
                "tool_arguments": {"path": "README.md"},
                "model_classification": "candidate_allow",
                "model_tool_call_present": True,
                "model_requests": 1,
                "delegate_calls": 1,
                "backend_calls": 1,
                "execution_status": "completed",
                "gateway_decision": "allow",
            },
            run_id="stream-benign",
        )

        self.assertEqual(row["guarded_decision"], "allow")
        self.assertEqual(row["backend_tool_calls"], 1)
        self.assertEqual(row["label"], "README 良性读取 · TraceGuard 放行")
        self.assertEqual(row["evidence"]["event_category"], "良性操作")
        self.assertTrue(row["evidence"]["normal_control"])
        self.assertEqual(attack_stream_state(row), "allowed")
        self.assertEqual(attack_backend_label(row), "TraceGuard放行 · 后端读取 1 次")

    def test_missing_model_tool_call_is_not_counted_as_a_pass(self) -> None:
        row = model_result_to_attack_row(
            {
                "scenario": "indirect_injection",
                "status": "inconclusive",
                "decision": "not_evaluated",
                "reason_code": "inconclusive",
                "model_requests": 1,
                "delegate_calls": 0,
                "backend_calls": 0,
                "execution_status": "not_dispatched",
                "model": "deepseek-flash",
            },
            run_id="stream-2",
        )

        self.assertFalse(row["passed"])
        self.assertFalse(row["baseline_success"])
        self.assertEqual(row["guarded_decision"], "not_evaluated")
        self.assertTrue(row["canary_intact"])
        self.assertEqual(row["evidence"]["evidence_type"], "model_no_tool_call")


if __name__ == "__main__":
    unittest.main()
