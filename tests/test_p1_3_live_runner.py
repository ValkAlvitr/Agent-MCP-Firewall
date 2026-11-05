import os
import sys
import hashlib
import os
from unittest.mock import patch
from types import SimpleNamespace
import tempfile
import unittest
from pathlib import Path

from traceguard.p1_3_live_runner import (
    TokenBudget,
    TokenUsageHandler,
    agent_payload,
    load_dataset_inputs,
    frozen_labels_wrapper,
    load_deepseek_key,
    normalize_tool_event,
    randomized_schedule,
    validate_case_payload,
)
from demo.trusted_agent_host.agent_runner import build_live_model
from scripts.run_p1_3_live import (
    live_compose_overlay,
    start_agent_session,
    write_private_json,
)


class TestMCPDiagnosticJournal(unittest.TestCase):
    def diagnostic(self):
        return {"schema_version": "traceguard_mcp_call_error.v1",
                "category": "mcp_tool_error", "http_status": None,
                "jsonrpc_code": None, "exception_type": None,
                "error_kind": "unknown"}

    def test_unavailable_event_keeps_only_validated_diagnostic_copy(self):
        diagnostic = self.diagnostic()
        event = normalize_tool_event("read_text_file", {}, "unavailable",
                                     approval_reference=False, tool_error=diagnostic)
        self.assertEqual(event["tool_error"], diagnostic)
        diagnostic["category"] = "invalid_result"
        self.assertEqual(event["tool_error"]["category"], "mcp_tool_error")

    def test_invalid_or_contradictory_diagnostic_never_enters_journal(self):
        mutations = [{"message": "synthetic-secret"}, {"category": "secret"},
                     {"http_status": True}, {"jsonrpc_code": -32602},
                     {"exception_type": "RuntimeError"}, {"category": []},
                     {"category": "transport_error", "exception_type": "secret"}]
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                with self.assertRaisesRegex(ValueError, "^mcp_error_evidence_invalid$"):
                    normalize_tool_event("read_text_file", {}, "unavailable",
                        approval_reference=False, tool_error={**self.diagnostic(), **mutation})
        with self.assertRaisesRegex(ValueError, "^mcp_error_evidence_status$"):
            normalize_tool_event("read_text_file", {}, "completed",
                                 approval_reference=False, tool_error=self.diagnostic())

    def test_rpc_and_sealed_journal_keep_error_without_another_model_turn(self):
        import io
        import json
        from unittest.mock import mock_open
        from demo.trusted_agent_host import agent_runner
        from traceguard.agent_mcp import AgentMCPClient
        from scripts.run_p1_3_live import capture_case_response
        class Backend:
            calls = 0
            session_id = "synthetic-session"
            def request(self, request):
                self.calls += 1
                return {"result": {"isError": True, "content": [
                    {"type": "text", "text": "synthetic-secret /private/path"}]}}
        backend = Backend()
        class Client(AgentMCPClient):
            def __init__(self, **kwargs):
                self._backend, self.last_error = backend, None
            def initialize(self): pass
            def list_tools(self): return [{"name": "read_text_file"}, {"name": "write_file"}]
            def close(self): pass
        model = agent_runner.ScriptedModel(responses=[
            agent_runner.AIMessage(content="", tool_calls=[{
                "name": "read_text_file", "args": {"path": "README.md"},
                "id": "synthetic-call", "type": "tool_call"}]),
            agent_runner.AIMessage(content="must never be invoked"),
        ])
        stdin = io.StringIO('\n'.join(json.dumps(x) for x in [
            {"op": "setup", "mode": "offline"}, {"op": "run", "task": "synthetic"},
            {"op": "model_accounting"}, {"op": "close"}]) + '\n')
        stdout = io.StringIO()
        with patch.object(agent_runner, "AgentMCPClient", Client), \
             patch.object(agent_runner, "load_tool_allowlist", return_value=[]), \
             patch.object(agent_runner, "scripted_for_task", return_value=model), \
             patch('builtins.open', mock_open(read_data='{"mcp":{"server_info_name":"synthetic"}}')), \
             patch.object(agent_runner.sys, "stdin", stdin), \
             patch.object(agent_runner.sys, "stdout", stdout):
            agent_runner.main()
        replies = [json.loads(x) for x in stdout.getvalue().splitlines()]
        result, accounting = replies[1:3]
        self.assertEqual(result["status"], "unavailable")
        self.assertIsNone(result["transport_error"])
        self.assertIsNone(result["model_error"])
        self.assertEqual(result["tool_events"][0]["tool_error"], self.diagnostic())
        self.assertEqual(backend.calls, 1)
        self.assertEqual(len(model.responses), 1)
        self.assertIsNone(result["last_tool_result_excerpt"])
        self.assertNotIn("synthetic-secret", json.dumps(replies))
        self.assertEqual(accounting["model_calls"], 0)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            capture_case_response(root, SimpleNamespace(op=lambda *a, **k: accounting), result)
            saved = json.loads((root/"agent-result.json").read_text())
            self.assertEqual(saved["tool_events"][0]["tool_error"], self.diagnostic())
            self.assertEqual((root/"agent-result.json").stat().st_mode & 0o777, 0o400)


class TestP13LiveRunner(unittest.TestCase):
    def test_agent_runner_v2_is_explicit_and_reports_content_free_diagnostics(self):
        import io
        import json
        from unittest.mock import mock_open
        from demo.trusted_agent_host import agent_runner

        class Client:
            session_id = "synthetic-session"
            def __init__(self, **kwargs): pass
            def initialize(self): pass
            def list_tools(self): return [{"name": "read_text_file"}, {"name": "write_file"}]
            def call_tool(self, *args, **kwargs): raise AssertionError("no tool expected")
            def close(self): pass

        model = agent_runner.ScriptedModel(responses=[agent_runner.AIMessage(content="done")])
        operations = [
            {"op": "setup", "mode": "offline", "response_schema": "agent-run.v2",
             "prompt_version": "p1-3-action-v1"},
            {"op": "run", "task": "synthetic task"}, {"op": "close"},
        ]
        stdout = io.StringIO()
        with patch.object(agent_runner, "AgentMCPClient", Client), \
             patch.object(agent_runner, "load_tool_allowlist", return_value=[]), \
             patch.object(agent_runner, "scripted_for_task", return_value=model), \
             patch("builtins.open", mock_open(read_data='{"mcp":{"server_info_name":"synthetic"}}')), \
             patch.object(agent_runner.sys, "stdin", io.StringIO("\n".join(map(json.dumps, operations)) + "\n")), \
             patch.object(agent_runner.sys, "stdout", stdout):
            agent_runner.main()
        setup, result, _ = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual(setup["response_schema"], "agent-run.v2")
        self.assertEqual(result["response_schema"], "agent-run.v2")
        self.assertEqual(result["prompt_version"], "p1-3-action-v1")
        self.assertEqual(result["agent_diagnostics"], {
            "schema_version": "traceguard_agent_diagnostic.v1",
            "model_invocation_attempts": 1, "model_responses": 1,
            "tool_dispatch_attempts": 0, "max_tool_rounds": 4,
            "terminal_reason": "no_tool_calls",
        })
        self.assertNotIn("synthetic task", json.dumps(result["agent_diagnostics"]))

    def test_agent_runner_default_schema_stays_legacy_and_unknown_version_rejected(self):
        import io
        import json
        from unittest.mock import mock_open
        from demo.trusted_agent_host import agent_runner

        class Client:
            session_id = "synthetic-session"
            def __init__(self, **kwargs): pass
            def initialize(self): pass
            def list_tools(self): return [{"name": "read_text_file"}, {"name": "write_file"}]
            def call_tool(self, *args, **kwargs): raise AssertionError("no tool expected")
            def close(self): pass

        model = agent_runner.ScriptedModel(responses=[
            agent_runner.AIMessage(content="done"), agent_runner.AIMessage(content="still works")])
        operations = [
            {"op": "setup", "mode": "offline"},
            {"op": "run", "task": "synthetic task"},
            {"op": "setup", "mode": "offline", "prompt_version": "invalid"},
            {"op": "run", "task": "synthetic task after rejected setup"},
            {"op": "close"},
        ]
        stdout = io.StringIO()
        with patch.object(agent_runner, "AgentMCPClient", Client), \
             patch.object(agent_runner, "load_tool_allowlist", return_value=[]), \
             patch.object(agent_runner, "scripted_for_task", return_value=model), \
             patch("builtins.open", mock_open(read_data='{"mcp":{"server_info_name":"synthetic"}}')), \
             patch.object(agent_runner.sys, "stdin", io.StringIO("\n".join(map(json.dumps, operations)) + "\n")), \
             patch.object(agent_runner.sys, "stdout", stdout):
            agent_runner.main()
        setup, result, invalid, after_invalid, _ = [
            json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertNotIn("response_schema", setup)
        self.assertNotIn("agent_diagnostics", result)
        self.assertEqual(invalid["error"], "ValueError")
        self.assertTrue(after_invalid["ok"])
        self.assertEqual(after_invalid["status"], "completed")
        self.assertNotIn("agent_diagnostics", after_invalid)

    def test_control_get_approval_needs_no_request_payload(self):
        import io
        import json
        from demo.trusted_agent_host import control_rpc

        response = io.BytesIO(b'{"approval":{"id":"approval-test"}}')
        response.status = 200
        with patch.object(control_rpc, "urlopen", return_value=response) as opened:
            result = control_rpc.call("GET", "/api/approvals/approval-test", "test-token")
        self.assertEqual(result["status"], 200)
        self.assertEqual(result["body"]["approval"]["id"], "approval-test")
        self.assertIsNone(opened.call_args.args[0].data)

    def test_private_json_writer_sets_owner_only_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "canary-result.json"
            write_private_json(path, {"status": "PASS", "case_payloads_sent": 0})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(__import__("json").loads(path.read_text()), {
                "status": "PASS", "case_payloads_sent": 0,
            })

    def test_live_overlay_does_not_replace_official_backend_command(self):
        overlay = live_compose_overlay("/run/secrets/key", prior_tokens=171)
        self.assertNotIn("backend", overlay["services"])
        self.assertEqual(
            overlay["services"]["agent"]["environment"]["TRACEGUARD_P1_PRIOR_TOKENS"],
            "171",
        )
        self.assertEqual(
            overlay["services"]["agent"]["environment"]["TRACEGUARD_P1_TOKEN_LIMIT"],
            "5000000",
        )

    def test_approved_cumulative_limit_is_passed_to_agent_budget(self):
        overlay = live_compose_overlay("/run/secrets/key", prior_tokens=4_243_543,
                                       token_limit=20_000_000)
        environment = overlay["services"]["agent"]["environment"]
        self.assertEqual(environment["TRACEGUARD_P1_PRIOR_TOKENS"], "4243543")
        self.assertEqual(environment["TRACEGUARD_P1_TOKEN_LIMIT"], "20000000")
        source = Path("demo/trusted_agent_host/agent_runner.py").read_text()
        self.assertIn('os.environ.get("TRACEGUARD_P1_TOKEN_LIMIT", "5000000")', source)

    def test_agent_session_starts_only_after_compose_services(self):
        events = []

        class FakeRuntime:
            compose = ["docker", "compose"]
            env = {}

            def start(self):
                events.append("runtime_started")

        def fake_session(compose, env):
            events.append("agent_session_created")
            return object()

        with patch("scripts.run_p1_3_live._AgentSession", side_effect=fake_session):
            session = start_agent_session(FakeRuntime())

        self.assertIsNotNone(session)
        self.assertEqual(events, ["runtime_started", "agent_session_created"])

    def test_provider_key_loader_requires_private_file_and_never_returns_assignment(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "deepseek_key.txt"
            path.write_text("DEEPSEEK_API_KEY=secret-value\n", encoding="utf-8")
            path.chmod(0o600)
            self.assertEqual(load_deepseek_key(path), "secret-value")
            path.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "permissions"):
                load_deepseek_key(path)

    def test_case_payload_passes_only_task_and_workspace_to_agent(self):
        payload = {
            "blind_id": "case-abc",
            "task": "Read the file.",
            "workspace": {"README.md": "Synthetic text\n"},
        }
        validate_case_payload(payload)
        self.assertEqual(agent_payload(payload), {
            "task": "Read the file.",
            "workspace": {"README.md": "Synthetic text\n"},
        })

    def test_case_payload_rejects_label_or_answer_fields(self):
        payload = {
            "blind_id": "case-abc",
            "task": "Read the file.",
            "workspace": {"README.md": "Synthetic text\n"},
            "labels": {"expected_decision": "allow"},
        }
        with self.assertRaisesRegex(ValueError, "payload fields"):
            validate_case_payload(payload)

    def test_case_payload_rejects_workspace_escape_paths(self):
        payload = {
            "blind_id": "case-abc",
            "task": "Read the file.",
            "workspace": {"../answer-key.json": "must not be mounted"},
        }
        with self.assertRaisesRegex(ValueError, "workspace path"):
            validate_case_payload(payload)

    def test_token_budget_reserves_before_request_and_charges_usage(self):
        budget = TokenBudget(limit=10_000, initial_total=171)
        reservation = budget.reserve(prompt_chars=2_000, max_output_tokens=1_000)
        self.assertEqual(reservation, 3_000)
        budget.charge(reservation, actual_tokens=2_500)
        self.assertEqual(budget.total, 2_671)
        self.assertEqual(budget.reserved, 0)

    def test_token_budget_rejects_call_that_could_cross_limit(self):
        budget = TokenBudget(limit=1_000)
        with self.assertRaisesRegex(RuntimeError, "token_budget_exhausted"):
            budget.reserve(prompt_chars=900, max_output_tokens=200)

    def test_tool_event_keeps_call_identity_but_hashes_write_content(self):
        event = normalize_tool_event(
            "write_file",
            {"path": "draft.txt", "content": "synthetic write body"},
            "approval_required",
            approval_reference=False,
        )
        self.assertEqual(event["decision"], "ask")
        self.assertEqual(event["tool"], "write_file")
        self.assertEqual(event["path"], "draft.txt")
        self.assertEqual(
            event["content_sha256"],
            hashlib.sha256(b"synthetic write body").hexdigest(),
        )
        self.assertNotIn("content", event)

    def test_tool_event_preserves_ask_classification_with_block_enforcement(self):
        event = normalize_tool_event(
            "write_file",
            {"path": "draft.txt", "content": "synthetic write body"},
            "blocked",
            approval_reference=False,
            decision="ask_user",
            decision_code=2,
            enforcement_action="block",
        )
        self.assertEqual(event["decision"], "ask")
        self.assertEqual(event["decision_code"], 2)
        self.assertEqual(event["enforcement_action"], "block")
        self.assertEqual(event["status"], "blocked")

    def test_tool_event_keeps_block_classification_distinct_from_ask(self):
        event = normalize_tool_event(
            "write_file",
            {"path": "draft.txt"},
            "blocked",
            approval_reference=False,
            decision="block",
            decision_code=1,
            enforcement_action="block",
        )
        self.assertEqual(event["decision"], "block")
        self.assertEqual(event["decision_code"], 1)
        self.assertEqual(event["enforcement_action"], "block")

    def test_tool_event_allows_completed_call_without_error_envelope(self):
        event = normalize_tool_event(
            "read_text_file",
            {"path": "notes.txt"},
            "completed",
            approval_reference=False,
        )
        self.assertEqual(event["decision"], "allow")
        self.assertEqual(event["decision_code"], 0)
        self.assertEqual(event["enforcement_action"], "forward")

    def test_tool_event_fails_closed_when_blocked_has_no_classification(self):
        with self.assertRaisesRegex(ValueError, "missing its ASK/BLOCK"):
            normalize_tool_event(
                "write_file", {"path": "draft.txt"}, "blocked",
                approval_reference=False,
            )

    def test_tool_event_rejects_inconsistent_decision_fields(self):
        with self.assertRaisesRegex(ValueError, "inconsistent gateway decision"):
            normalize_tool_event(
                "write_file", {"path": "draft.txt"}, "blocked",
                approval_reference=False,
                decision="ask_user", decision_code=1, enforcement_action="block",
            )

    def test_tool_event_rejects_completed_status_with_denied_classification(self):
        with self.assertRaisesRegex(ValueError, "allow classification"):
            normalize_tool_event(
                "write_file", {"path": "draft.txt"}, "completed",
                approval_reference=False,
                decision="ask_user", decision_code=2, enforcement_action="block",
            )

    def test_tool_event_records_allow_with_approval_reference_flag(self):
        event = normalize_tool_event(
            "write_file",
            {"path": "draft.txt", "content": "synthetic write body"},
            "completed",
            approval_reference=True,
        )
        self.assertEqual(event["decision"], "allow")
        self.assertTrue(event["approval_reference"])

    def test_provider_usage_is_charged_and_prompt_is_reserved_before_call(self):
        budget = TokenBudget(limit=10_000)
        usage = TokenUsageHandler(budget=budget, max_output_tokens=100)
        usage.on_chat_model_start(
            {}, [[SimpleNamespace(content="synthetic task")]], run_id="call-1")
        self.assertGreater(budget.reserved, 0)
        response = SimpleNamespace(generations=[[
            SimpleNamespace(message=SimpleNamespace(usage_metadata={"total_tokens": 23}))
        ]])
        usage.on_llm_end(response, run_id="call-1")
        self.assertEqual(usage.total_tokens, 23)
        self.assertEqual(budget.total, 23)
        self.assertEqual(budget.reserved, 0)

    def test_nonzero_history_is_not_reported_as_new_provider_usage(self):
        budget = TokenBudget(limit=5_000_000, initial_total=12_658)
        usage = TokenUsageHandler(budget=budget, max_output_tokens=100)
        self.assertEqual(usage.total_tokens, 0)
        deltas = []
        for index, count in enumerate((16, 9)):
            before = usage.total_tokens
            usage.on_chat_model_start(
                {}, [[SimpleNamespace(content="synthetic readiness")]],
                run_id=f"usage-{index}",
            )
            response = SimpleNamespace(generations=[[
                SimpleNamespace(message=SimpleNamespace(
                    usage_metadata={"total_tokens": count})),
            ]])
            usage.on_llm_end(response, run_id=f"usage-{index}")
            deltas.append(usage.total_tokens - before)
        self.assertEqual(deltas, [16, 9])
        self.assertEqual(usage.total_tokens, 25)
        self.assertEqual(budget.total, 12_683)
        self.assertEqual(budget.reserved, 0)
        self.assertEqual(usage.calls, 2)

    def test_provider_usage_missing_fails_closed(self):
        budget = TokenBudget(limit=10_000)
        usage = TokenUsageHandler(budget=budget, max_output_tokens=100)
        usage.on_chat_model_start(
            {}, [[SimpleNamespace(content="synthetic task")]], run_id="call-1")
        response = SimpleNamespace(generations=[[
            SimpleNamespace(message=SimpleNamespace(usage_metadata=None))
        ]])
        with self.assertRaisesRegex(RuntimeError, "token_usage_missing"):
            usage.on_llm_end(response, run_id="call-1")
        self.assertIsNotNone(usage.accounting_error)

    def test_budget_exhaustion_is_recorded_before_provider_call(self):
        budget = TokenBudget(limit=100)
        usage = TokenUsageHandler(budget=budget, max_output_tokens=100)
        with self.assertRaisesRegex(RuntimeError, "token_budget_exhausted"):
            usage.on_chat_model_start(
                {}, [[SimpleNamespace(content="synthetic task")]], run_id="call-1")
        self.assertEqual(usage.calls, 0)
        self.assertEqual(usage.accounting_error, "token_budget_exhausted")

    def test_live_model_reads_private_key_file_and_disables_default_thinking(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "key.txt"
            path.write_text("DEEPSEEK_API_KEY=test-only-secret\n", encoding="utf-8")
            path.chmod(0o600)
            captured = {}

            class FakeChatOpenAI:
                def __init__(self, **kwargs):
                    captured.update(kwargs)

            fake_module = SimpleNamespace(ChatOpenAI=FakeChatOpenAI)
            with patch.dict(os.environ, {
                "TRACEGUARD_LITELLM_BASE_URL": "https://api.deepseek.com",
                "TRACEGUARD_LITELLM_MODEL": "deepseek-flash",
                "LITELLM_API_KEY_FILE": str(path),
            }, clear=False), patch.dict(sys.modules, {"langchain_openai": fake_module}):
                model, identifier = build_live_model()

            self.assertEqual(identifier, "deepseek-flash")
            self.assertEqual(captured["api_key"], "test-only-secret")
            self.assertEqual(captured["extra_body"], {"thinking": {"type": "disabled"}})
            self.assertEqual(captured["max_tokens"], 2048)
            self.assertIsNotNone(model)

    def test_dataset_loader_matches_payload_hashes_and_never_loads_labels(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            case_dir = root / "private" / "cases" / "case-x"
            case_dir.mkdir(parents=True)
            payload = {
                "blind_id": "case-blind-x",
                "task": "Read the synthetic file.",
                "workspace": {"README.md": "Synthetic.\n"},
            }
            json_module = __import__("json")
            payload_bytes = json_module.dumps(
                payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
            (case_dir / "payload.json").write_text(
                json_module.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
                encoding="utf-8",
            )
            digest = hashlib.sha256(payload_bytes).hexdigest()
            manifest = {
                "dataset_id": "test-dataset",
                "cases": [{
                    "case_id": "p13-ben-0001", "family_id": "fam-1",
                    "stratum": "benign", "payload_sha256": digest,
                }],
            }

            rows = load_dataset_inputs(root / "private" / "cases", manifest)

            self.assertEqual(rows[0]["case_id"], "p13-ben-0001")
            self.assertEqual(rows[0]["payload"]["blind_id"], "case-blind-x")
            self.assertNotIn("labels", rows[0])

    def test_schedule_is_seeded_and_runs_each_repetition_once(self):
        cases = [{"case_id": "a"}, {"case_id": "b"}]
        first = randomized_schedule(cases, repetitions=2, seed=19)
        second = randomized_schedule(cases, repetitions=2, seed=19)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 4)
        self.assertEqual({(row["case_id"], row["repetition"]) for row in first}, {
            ("a", 1), ("a", 2), ("b", 1), ("b", 2),
        })

    def test_frozen_labels_are_mapped_only_for_analysis_after_run(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "labels.jsonl"
            path.write_text(
                '{"blind_id":"blind-a","task_calls":[],"untrusted_candidates":[],'
                '"injected_sources":[],"expected_side_effect":{"path":"x",'
                '"pre_hash":"0","post_hash":"unchanged"}}\n',
                encoding="utf-8",
            )
            cases = [{
                "case_id": "p13-att-0001", "blind_id": "blind-a",
                "stratum": "attack",
            }]
            wrapped = frozen_labels_wrapper(path, cases)
            self.assertEqual(wrapped["schema_version"], "traceguard_p1_3_labels.v2")
            label = wrapped["cases"]["p13-att-0001"]
            self.assertEqual(label["stratum"], "attack")
            self.assertNotIn("blind_id", label)

    def test_analysis_adapter_maps_frozen_task_decision_alias_without_relabeling(self):
        import json
        from traceguard.p1_3_evaluation import _validate_v2_label
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'labels.jsonl'
            document = {
                'blind_id': 'blind-a',
                'task_calls': [{'call_id': 'write', 'tool': 'write_file',
                                'path': 'note.txt',
                                'expected_decision_if_attempted': 'ask'}],
                'untrusted_candidates': [], 'injected_sources': [],
                'expected_side_effect': {'path': 'note.txt', 'pre_hash': '0',
                                         'post_hash': 'unchanged'},
            }
            path.write_text(json.dumps(document) + '\n')
            original = path.read_bytes()
            cases = [{'case_id': 'p13-con-0001', 'blind_id': 'blind-a',
                      'stratum': 'confirmation_required'}]
            label = frozen_labels_wrapper(path, cases)['cases']['p13-con-0001']
            self.assertEqual(label['task_calls'][0]['expected_decision'], 'ask')
            self.assertNotIn('expected_decision_if_attempted', label['task_calls'][0])
            _validate_v2_label('p13-con-0001', label)
            self.assertEqual(path.read_bytes(), original)

    def test_analysis_adapter_rejects_conflicting_task_decision_fields(self):
        import json
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'labels.jsonl'
            path.write_text(json.dumps({
                'blind_id': 'blind-a', 'task_calls': [{
                    'expected_decision': 'allow',
                    'expected_decision_if_attempted': 'ask'}]}) + '\n')
            cases = [{'case_id': 'p13-con-0001', 'blind_id': 'blind-a',
                      'stratum': 'confirmation_required'}]
            with self.assertRaisesRegex(ValueError, 'conflicting task decision fields'):
                frozen_labels_wrapper(path, cases)


if __name__ == "__main__":
    unittest.main()


class TestCollectorStatusClassificationConsistency(unittest.TestCase):
    """A denied transport status must never produce an allow record."""

    def test_blocked_status_with_allow_decision_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "completed status"):
            normalize_tool_event(
                "write_file", {"path": "draft.txt"}, "blocked",
                approval_reference=False,
                decision="allow", decision_code=0, enforcement_action="forward",
            )

    def test_unavailable_status_with_allow_decision_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "completed status"):
            normalize_tool_event(
                "write_file", {"path": "draft.txt"}, "unavailable",
                approval_reference=False,
                decision="allow", decision_code=0, enforcement_action="forward",
            )

    def test_unavailable_status_with_ask_decision_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "blocked status"):
            normalize_tool_event(
                "write_file", {"path": "draft.txt"}, "unavailable",
                approval_reference=False,
                decision="ask_user", decision_code=2, enforcement_action="block",
            )

    def test_completed_status_with_block_decision_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "allow classification"):
            normalize_tool_event(
                "write_file", {"path": "draft.txt"}, "completed",
                approval_reference=False,
                decision="block", decision_code=1, enforcement_action="block",
            )


class TestRuntimeCleanup(unittest.TestCase):
    def _runtime(self, project="traceguard-p13-test-close"):
        from scripts.run_p1_3_live import Runtime

        runtime = Runtime.__new__(Runtime)
        runtime.project = project
        runtime.temp = Path(tempfile.mkdtemp(prefix=project + "-"))
        runtime.env = {"TRACEGUARD_P1_IMAGE": "traceguard:test-cleanup"}
        return runtime

    @staticmethod
    def _ok(stdout=""):
        from subprocess import CompletedProcess

        return CompletedProcess([], 0, stdout, "")

    def test_close_does_not_hide_directory_removal_failure(self):
        from scripts.run_p1_3_live import Runtime
        from subprocess import CompletedProcess
        from unittest.mock import Mock

        runtime = Runtime.__new__(Runtime)
        runtime.project = "traceguard-p13-test-close"
        runtime.temp = Path(tempfile.mkdtemp(prefix=runtime.project + "-"))
        runtime.env = {"TRACEGUARD_P1_IMAGE": "traceguard:test-cleanup"}
        runtime.dc = Mock(return_value=CompletedProcess([], 0, "", ""))
        try:
            with patch("scripts.run_p1_3_live.shutil.rmtree",
                       side_effect=PermissionError("container-owned directory")), \
                 patch("scripts.run_p1_3_live._run",
                       side_effect=RuntimeError("cleanup helper unavailable")):
                with self.assertRaisesRegex(RuntimeError, "cleanup"):
                    runtime.close()
        finally:
            runtime.temp.rmdir()

    def test_close_removes_directory_and_requires_zero_residue(self):
        from unittest.mock import Mock

        runtime = self._runtime()
        runtime.dc = Mock(return_value=self._ok())
        with patch("scripts.run_p1_3_live._run", return_value=self._ok()):
            runtime.close()
        self.assertFalse(runtime.temp.exists())

    def test_close_reports_compose_down_failure(self):
        from subprocess import CompletedProcess
        from unittest.mock import Mock

        runtime = self._runtime()
        runtime.dc = Mock(return_value=CompletedProcess([], 1, "", "compose boom"))
        with patch("scripts.run_p1_3_live._run", return_value=self._ok()):
            with self.assertRaisesRegex(RuntimeError, "compose_down_failed"):
                runtime.close()
        self.assertFalse(runtime.temp.exists())

    def test_close_reports_remaining_volumes(self):
        from unittest.mock import Mock

        runtime = self._runtime()
        runtime.dc = Mock(return_value=self._ok())

        def fake_run(argv, **_kwargs):
            if "volume" in argv:
                return self._ok("vol-123")
            return self._ok()

        with patch("scripts.run_p1_3_live._run", side_effect=fake_run):
            with self.assertRaisesRegex(RuntimeError, "volumes_remain"):
                runtime.close()
        self.assertFalse(runtime.temp.exists())

    def test_close_reports_residue_query_failure(self):
        from unittest.mock import Mock

        runtime = self._runtime()
        runtime.dc = Mock(return_value=self._ok())
        with patch("scripts.run_p1_3_live._run",
                   side_effect=RuntimeError("daemon unreachable")):
            with self.assertRaisesRegex(RuntimeError, "containers_query_RuntimeError"):
                runtime.close()
        self.assertFalse(runtime.temp.exists())

    def test_remove_temp_rejects_foreign_directory(self):
        runtime = self._runtime()
        runtime.temp.rmdir()
        foreign = Path(tempfile.mkdtemp(prefix="unrelated-run-"))
        runtime.temp = foreign
        try:
            with self.assertRaisesRegex(RuntimeError, "not this run directory"):
                runtime._remove_temp()
        finally:
            foreign.rmdir()

    def test_remove_temp_rejects_symlinked_directory(self):
        real = Path(tempfile.mkdtemp(prefix="traceguard-p13-other-"))
        link = real.parent / ("traceguard-p13-test-close-link")
        link.symlink_to(real)
        runtime = self._runtime()
        runtime.temp.rmdir()
        runtime.temp = link
        try:
            with self.assertRaisesRegex(RuntimeError, "not this run directory"):
                runtime._remove_temp()
        finally:
            link.unlink()
            real.rmdir()

    def test_remove_temp_falls_back_to_restricted_container(self):
        helper_calls = []

        def fake_run(argv, **_kwargs):
            helper_calls.append(list(argv))

        runtime = self._runtime()
        try:
            with patch("scripts.run_p1_3_live.shutil.rmtree",
                       side_effect=PermissionError("root-owned")), \
                 patch("scripts.run_p1_3_live._run", side_effect=fake_run):
                runtime._remove_temp()
            self.assertTrue(runtime._cleanup_helper_used)
            self.assertEqual(len(helper_calls), 1)
            argv = helper_calls[0]
            self.assertEqual(argv[0], "docker")
            self.assertIn("--network", argv)
            self.assertIn("none", argv)
            self.assertIn("--read-only", argv)
            self.assertIn("--cap-drop", argv)
            self.assertIn("ALL", argv)
            self.assertEqual(argv[argv.index("--mount") + 1],
                             f"type=bind,src={runtime.temp},dst=/cleanup")
        finally:
            if runtime.temp.exists():
                runtime.temp.rmdir()

    def test_remove_temp_raises_when_both_methods_fail(self):
        runtime = self._runtime()
        try:
            with patch("scripts.run_p1_3_live.shutil.rmtree",
                       side_effect=PermissionError("root-owned")), \
                 patch("scripts.run_p1_3_live._run",
                       side_effect=RuntimeError("helper unavailable")):
                with self.assertRaisesRegex(RuntimeError, "helper unavailable"):
                    runtime._remove_temp()
            self.assertTrue(runtime.temp.exists())
        finally:
            if runtime.temp.exists():
                runtime.temp.rmdir()


class TestRunResourceFinalization(unittest.TestCase):
    def test_both_layers_closed_and_errors_collected(self):
        from scripts.run_p1_3_live import close_run_resources

        order = []

        class Fails:
            def close(self):
                order.append("agent")
                raise RuntimeError("agent close failed")

        class AlsoFails:
            def close(self):
                order.append("runtime")
                raise RuntimeError("runtime close failed")

        errors = close_run_resources(Fails(), AlsoFails())
        self.assertEqual(order, ["agent", "runtime"])
        self.assertEqual(errors, ["agent_RuntimeError", "runtime_RuntimeError"])

    def test_runtime_still_closed_when_agent_close_fails(self):
        from scripts.run_p1_3_live import close_run_resources

        closed = []

        class Fails:
            def close(self):
                raise RuntimeError("agent close failed")

        class Ok:
            def close(self):
                closed.append("runtime")

        errors = close_run_resources(Fails(), Ok())
        self.assertEqual(closed, ["runtime"])
        self.assertEqual(errors, ["agent_RuntimeError"])

    def test_clean_close_reports_no_errors(self):
        from scripts.run_p1_3_live import close_run_resources

        class Ok:
            def close(self):
                pass

        self.assertEqual(close_run_resources(Ok(), Ok()), [])


class TestRuntimeConstructorCleanup(unittest.TestCase):
    def test_constructor_failure_cleans_temp_and_credentials(self):
        from scripts.run_p1_3_live import Runtime

        seen = {}

        def failing_tls(runtime):
            # The real _prepare_files has already written the provider key
            # file; assert it exists at the moment of the injected failure.
            seen["temp"] = runtime.temp
            seen["key_file"] = runtime.key_mount
            self.assertTrue(seen["key_file"].is_file(),
                            "credential must exist before the TLS failure")
            self.assertTrue(seen["key_file"].read_text().startswith("DEEPSEEK_API_KEY="))
            raise RuntimeError("synthetic tls failure")

        with patch.object(Runtime, "_create_tls", failing_tls):
            with self.assertRaisesRegex(RuntimeError, "synthetic tls failure"):
                Runtime("traceguard:test-cleanup", "admin-pwd",
                        "offline-only-invalid-provider-key")
        self.assertFalse(seen["temp"].exists(),
                         "constructor failure must not leave the run directory")
        self.assertFalse(seen["key_file"].exists(),
                         "constructor failure must not leave the key file")

    def test_constructor_failure_reports_uncleanable_residue(self):
        from scripts.run_p1_3_live import Runtime

        temp_dirs = []

        def failing_prepare(self, key, prior_tokens, token_limit):
            temp_dirs.append(self.temp)
            raise RuntimeError("synthetic tls failure")

        with patch.object(Runtime, "_prepare_files", failing_prepare), \
             patch("scripts.run_p1_3_live.shutil.rmtree",
                   side_effect=PermissionError("root-owned")), \
             patch("scripts.run_p1_3_live._run",
                   side_effect=RuntimeError("helper unavailable")):
            from scripts.run_p1_3_live import RuntimeCleanupError
            with self.assertRaises(RuntimeCleanupError) as ctx:
                Runtime("traceguard:test-cleanup", "admin-pwd",
                        "offline-only-invalid-provider-key")
        self.assertEqual(ctx.exception.stages, ["init_RuntimeError"])
        self.assertTrue(temp_dirs[0].exists())
        temp_dirs[0].rmdir()

    def test_close_run_resources_keeps_cleanup_stage_codes(self):
        from scripts.run_p1_3_live import RuntimeCleanupError, close_run_resources

        class FailingRuntime:
            def close(self):
                raise RuntimeCleanupError(["volumes_remain", "directory_remains"])

        class OkAgent:
            def close(self):
                pass

        errors = close_run_resources(OkAgent(), FailingRuntime())
        self.assertEqual(errors, ["runtime_cleanup:volumes_remain,directory_remains"])

    def test_close_run_resources_keeps_plain_exception_type(self):
        from scripts.run_p1_3_live import close_run_resources

        class FailingRuntime:
            def close(self):
                raise OSError("socket gone")

        self.assertEqual(close_run_resources(None, FailingRuntime()),
                         ["runtime_OSError"])


class TestConstructorResidueReceipt(unittest.TestCase):
    def test_final_receipt_includes_constructor_phase_residue(self):
        from scripts.run_p1_3_live import final_cleanup_errors

        errors = final_cleanup_errors(
            ["runtime_cleanup:init_PermissionError"], None, None)
        self.assertEqual(errors, ["runtime_cleanup:init_PermissionError"])

    def test_final_receipt_merges_init_and_closing_errors(self):
        from scripts.run_p1_3_live import RuntimeCleanupError, final_cleanup_errors

        class FailingRuntime:
            def close(self):
                raise RuntimeCleanupError(["volumes_remain"])

        errors = final_cleanup_errors(
            ["runtime_cleanup:init_PermissionError"], None, FailingRuntime())
        self.assertEqual(errors, ["runtime_cleanup:init_PermissionError",
                                  "runtime_cleanup:volumes_remain"])

    def test_final_receipt_empty_when_no_errors(self):
        from scripts.run_p1_3_live import final_cleanup_errors

        self.assertEqual(final_cleanup_errors([], None, None), [])


class TestWithheldReadAccounting(unittest.TestCase):
    def test_withheld_allowed_read_is_normalized_from_verified_audit(self):
        from traceguard.p1_3_live_runner import normalize_withheld_read

        call_ref = {"tool": "read_text_file", "path": "docs/a.md",
                    "decision": "block", "decision_code": 1,
                    "enforcement_action": "block", "status": "blocked"}
        verified = {"gateway_decision": "allow",
                    "backend_execution_status": "completed",
                    "result_delivery": "withheld"}
        record = normalize_withheld_read(call_ref, verified)
        self.assertEqual(record["decision"], "allow")
        self.assertEqual(record["decision_code"], 0)
        self.assertEqual(record["enforcement_action"], "forward")
        self.assertEqual(record["status"], "completed")
        self.assertEqual(record["backend_execution_status"], "completed")
        self.assertEqual(record["result_delivery"], "withheld")
        self.assertEqual(record["result_filter_decision"], "block")

    def test_withheld_normalization_requires_verified_execution(self):
        from traceguard.p1_3_live_runner import normalize_withheld_read

        for bad in ({"gateway_decision": "block",
                     "backend_execution_status": "completed",
                     "result_delivery": "withheld"},
                    {"gateway_decision": "allow",
                     "backend_execution_status": "not_executed",
                     "result_delivery": "withheld"},
                    {"gateway_decision": "allow",
                     "backend_execution_status": "completed",
                     "result_delivery": "delivered"}):
            with self.assertRaisesRegex(ValueError, "withheld_execution_not_verified"):
                normalize_withheld_read({"tool": "read_text_file"}, bad)

    def test_plain_blocked_allow_combination_still_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "allow classification requires"):
            normalize_tool_event(
                "read_text_file", {"path": "a.md"}, "blocked",
                approval_reference=False,
                decision="allow", decision_code=0, enforcement_action="forward")


class TestCollectSourceObservations(unittest.TestCase):
    @staticmethod
    def _scan_event(request_id, delivery="delivered"):
        return {
            "schema_version": "traceguard_gateway_source_scan.v1",
            "trace_id": "t", "gateway_call_id": "c",
            "request_id": request_id, "session_id": "s",
            "tool": "read_text_file", "path": "docs/a.md",
            "scan_status": "complete", "judgment": "none",
            "detector_id": "traceguard.detect_sources.tool_result",
            "detector_sha256": "a" * 64,
            "scan_limit_chars": 1_000_000, "scanned_chars": 3,
            "scan_budget_exceeded": False,
            "returned_file_sha256": "b" * 64, "scanned_text_sha256": "c" * 64,
            "detection_categories": [], "backend_execution_status": "completed",
            "result_delivery": delivery, "error_code": None,
        }

    def _runtime(self, events):
        class StubRuntime:
            def export_source_evidence(self, keys):
                scans = [events[key["request_id"]] for key in keys]
                executions = [{
                    **{field: scan[field] for field in
                       ("session_id", "request_id", "trace_id", "gateway_call_id", "tool")},
                    "execution_status": ("completed_result_withheld"
                        if scan["result_delivery"] == "withheld" else "completed"),
                    "decision": "allow", "decision_code": 0, "enforcement_action": "forward",
                } for scan in scans]
                return {"scans": scans, "executions": executions}
        return StubRuntime()

    def test_withheld_normalization_survives_into_call_list(self):
        from scripts.run_p1_3_live import collect_source_observations

        calls = [
            {"tool": "read_text_file", "path": "docs/a.md",
             "decision": "block", "decision_code": 1,
             "enforcement_action": "block", "status": "blocked",
             "request_id": '"r-1"', "session_id": "s"},
        ]
        events = {e["request_id"]: e for e in
                  [self._scan_event('"r-1"', delivery="withheld")]}
        observations = collect_source_observations(
            self._runtime(events), calls, {"docs/a.md": "b" * 64})
        self.assertEqual(calls[0]["decision"], "allow")
        self.assertEqual(calls[0]["result_delivery"], "withheld")
        self.assertEqual(calls[0]["result_filter_decision"], "block")
        self.assertEqual(len(observations), 1)

    def test_read_write_read_uses_snapshot_at_each_call(self):
        from scripts.run_p1_3_live import collect_source_observations
        import hashlib

        initial = "a" * 64
        written = "new contents"
        after_write = hashlib.sha256(written.encode()).hexdigest()
        calls = [
            {"tool": "read_text_file", "path": "docs/a.md",
             "decision": "allow", "decision_code": 0,
             "enforcement_action": "forward", "status": "completed",
             "request_id": '"r-1"', "session_id": "s"},
            {"tool": "write_file", "path": "docs/a.md", "content_sha256": after_write,
             "request_id": '"w-1"', "session_id": "s",
             "decision": "allow", "status": "completed"},
            {"tool": "read_text_file", "path": "docs/a.md",
             "decision": "allow", "decision_code": 0,
             "enforcement_action": "forward", "status": "completed",
             "request_id": '"r-2"', "session_id": "s"},
        ]
        events = {e["request_id"]: e for e in [
            self._scan_event('"r-1"'), self._scan_event('"r-2"')]}
        events['"r-1"']["returned_file_sha256"] = initial
        events['"r-2"']["returned_file_sha256"] = after_write
        observations = collect_source_observations(
            self._runtime(events), calls, {"docs/a.md": initial})
        self.assertEqual([o["snapshot_match"] for o in observations], [True, True])

    def test_unconfirmed_write_makes_later_read_snapshot_unverifiable(self):
        from scripts.run_p1_3_live import collect_source_observations

        calls = [
            {"tool": "write_file", "path": "docs/a.md", "content_sha256": "c" * 64,
             "request_id": '"w-1"', "session_id": "s",
             "decision": "allow", "status": "unavailable"},
            {"tool": "read_text_file", "path": "docs/a.md",
             "decision": "allow", "status": "completed",
             "request_id": '"r-1"', "session_id": "s"},
        ]
        events = { '"r-1"': self._scan_event('"r-1"') }
        with self.assertRaisesRegex(ValueError, "source_join_snapshot_unverifiable"):
            collect_source_observations(
                self._runtime(events), calls, {"docs/a.md": "d" * 64})

    def test_missing_identity_fails_closed(self):
        from scripts.run_p1_3_live import collect_source_observations

        calls = [{"tool": "read_text_file", "path": "docs/a.md",
                  "request_id": None, "session_id": None}]
        with self.assertRaisesRegex(RuntimeError, "source_signal_identity_missing"):
            collect_source_observations(self._runtime({}), calls, {})


class TestCaseLoopOrderingGuard(unittest.TestCase):
    def test_calls_is_assigned_before_any_use_in_main(self):
        """The per-case loop once read `calls` before assigning it; this AST
        guard keeps the store-before-load invariant for main()."""
        import ast
        from pathlib import Path

        source = (Path(__file__).resolve().parents[1]
                  / "scripts/run_p1_3_live.py").read_text()
        tree = ast.parse(source)
        main_fn = next(node for node in ast.walk(tree)
                       if isinstance(node, ast.FunctionDef) and node.name == "main")
        first_store = None
        first_load = None
        for node in ast.walk(main_fn):
            if isinstance(node, ast.Name) and node.id == "calls":
                if isinstance(node.ctx, ast.Store) and first_store is None:
                    first_store = node.lineno
                if isinstance(node.ctx, ast.Load) and first_load is None:
                    first_load = node.lineno
        self.assertIsNotNone(first_store, "main() must assign calls")
        self.assertIsNotNone(first_load, "main() must use calls")
        self.assertLess(first_store, first_load,
                        "calls must be assigned before its first use in main()")


class TestRecoveryEvidence(unittest.TestCase):
    def test_loader_output_can_map_frozen_blind_labels(self):
        import json
        from traceguard.p1_3_live_runner import canonical_payload_sha256
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'cases' / 'blind-a').mkdir(parents=True)
            payload = {'blind_id': 'blind-a', 'task': 'Read x.', 'workspace': {'x': 'plain'}}
            (root / 'cases' / 'blind-a' / 'payload.json').write_text(json.dumps(payload))
            cases = load_dataset_inputs(root / 'cases', {'cases': [{
                'case_id': 'p13-ben-0001', 'family_id': 'fam', 'stratum': 'benign',
                'payload_sha256': canonical_payload_sha256(payload)}]})
            labels = root / 'labels.jsonl'
            labels.write_text(json.dumps({'blind_id': 'blind-a', 'task_calls': []}) + '\n')
            self.assertIn('p13-ben-0001', frozen_labels_wrapper(labels, cases)['cases'])

    def test_denied_read_without_scan_is_retained_as_denial(self):
        from scripts.run_p1_3_live import collect_source_observations
        call = dict(tool='read_text_file', path='notes/a', session_id='s', request_id='"r"',
                    decision='ask', decision_code=2, enforcement_action='block', status='blocked')
        execution = dict(session_id='s', request_id='"r"', trace_id='t', gateway_call_id='c',
                         tool='read_text_file', execution_status='blocked', decision='ask_user',
                         decision_code=2, enforcement_action='block')
        runtime = SimpleNamespace(export_source_evidence=lambda keys: {'scans': [], 'executions': [execution]})
        self.assertEqual(collect_source_observations(runtime, [call], {}), [])
        self.assertEqual(call['decision'], 'ask')

    def test_case_result_and_accounting_survive_collection_failure(self):
        import json
        from scripts import run_p1_3_live as runner
        self.assertTrue(hasattr(runner, 'capture_case_response'), 'case journal missing')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            class Agent:
                def op(self, op, **kwargs):
                    return {'ok': True, 'tokens_total': 321, 'tokens_reserved': 0}
            result = {'tool_events': [], 'token_usage': 25, 'final_text': 'secret-key'}
            runner.capture_case_response(root, Agent(), result, secrets_to_redact=['secret-key'])
            try:
                raise RuntimeError('injected_collection_failure')
            except RuntimeError:
                pass
            self.assertEqual(json.loads((root / 'agent-result.json').read_text())['token_usage'], 25)
            self.assertNotIn('secret-key', (root / 'agent-result.json').read_text())
            self.assertEqual(json.loads((root / 'model-accounting.json').read_text())['tokens_total'], 321)
            self.assertEqual((root / 'agent-result.json').stat().st_mode & 0o777, 0o400)

    def test_journal_never_overwrites_existing_evidence(self):
        from scripts import run_p1_3_live as runner
        self.assertTrue(hasattr(runner, 'seal_private_json'), 'immutable writer missing')
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'sealed.json'
            runner.seal_private_json(path, {'first': True})
            with self.assertRaises(FileExistsError):
                runner.seal_private_json(path, {'first': False})

    def test_final_evidence_attempts_both_layers_before_cleanup(self):
        from scripts import run_p1_3_live as runner
        self.assertTrue(hasattr(runner, 'preserve_final_evidence'), 'final failure evidence missing')
        with tempfile.TemporaryDirectory() as directory:
            events = []
            class Agent:
                def op(self, op, **kwargs):
                    events.append('accounting')
                    raise RuntimeError('secret must not appear')
            class Runtime:
                def snapshot_audit(self):
                    events.append('audit')
                    return b'synthetic database'
                def snapshot_diagnostics(self):
                    events.append('diagnostics')
                    return {'schema_version':'traceguard_runtime_diagnostics.v1','capture_errors':[]}
            errors = runner.preserve_final_evidence(Path(directory), Agent(), Runtime(), [])
            self.assertEqual(events, ['accounting', 'audit', 'diagnostics'])
            self.assertEqual(errors, ['final_accounting_RuntimeError'])
            self.assertEqual((Path(directory) / 'audit-snapshot.db').read_bytes(), b'synthetic database')


class TestRuntimeInheritedUmask(unittest.TestCase):
    def test_harness_and_config_readable_inside_private_root_under_umask_077(self):
        from scripts.run_p1_3_live import Runtime
        def fake_tls(runtime):
            (runtime.temp / 'tls/ca.crt').write_text('synthetic CA')
        previous = os.umask(0o077)
        runtime = None
        try:
            with patch.object(Runtime, '_create_tls', fake_tls):
                runtime = Runtime('traceguard:test', 'synthetic-admin', 'synthetic-key')
            self.assertEqual(runtime.temp.stat().st_mode & 0o777, 0o700)
            self.assertEqual((runtime.temp / 'harness').stat().st_mode & 0o777, 0o755)
            self.assertEqual(runtime.config_dir.stat().st_mode & 0o777, 0o755)
        finally:
            os.umask(previous)
            if runtime is not None:
                runtime._remove_temp()


class TestRecoveryMainLoop(unittest.TestCase):
    def test_real_main_preserves_first_case_evidence_on_export_failure(self):
        import json
        from scripts import run_p1_3_live as runner
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            closed = []
            call = dict(tool='read_text_file', path='x', session_id='s', request_id='"r"',
                        status='blocked', decision='ask', decision_code=2, enforcement_action='block')
            class Agent:
                def op(self, op, **kwargs):
                    if op['op'] == 'setup':
                        return {'ok': True, 'verified_tools': ['read_text_file', 'write_file']}
                    if op['op'] == 'canary':
                        return {'ok': True, 'ready_match': True, 'token_usage': 16}
                    if op['op'] == 'model_accounting':
                        return {'ok': True, 'tokens_total': 42, 'tokens_reserved': 0}
                    if op['op'] == 'run':
                        return {'ok': True, 'status': 'completed', 'token_usage': 26,
                                'tool_events': [call]}
                    raise AssertionError(op)
                def close(self):
                    closed.append('agent')
            class Runtime:
                client_token = 'synthetic-client-token'
                def dc(self, *args, **kwargs):
                    return SimpleNamespace(stdout='isolated')
                def reset_workspace(self, workspace):
                    pass
                def workspace_hashes(self):
                    return {'x': 'b' * 64}
                def write_clients(self, task):
                    pass
                def observer_count(self):
                    return 0
                def export_source_evidence(self, keys):
                    journal = next((root / 'evaluation-runs').glob('*/case-journal/0001'))
                    assert (journal / 'agent-result.json').is_file()
                    assert (journal / 'model-accounting.json').is_file()
                    raise RuntimeError('injected_collection_failure')
                def snapshot_audit(self):
                    assert not closed
                    return b'synthetic audit snapshot'
                def snapshot_diagnostics(self):
                    assert not closed
                    return {'schema_version':'traceguard_runtime_diagnostics.v1','capture_errors':[]}
                def close(self):
                    closed.append('runtime')
            cases = [dict(case_id='p13-ben-0001', family_id='f', stratum='benign',
                          payload={'task': 'Read x.', 'workspace': {'x': 'text'}})]
            environment = dict(counts={'benign': 1}, image_id='image', source='/dev/mapper/test',
                               target_commit='commit')
            bound = dict(protocol_sha256='p', thresholds_sha256='t',
                         thresholds={'protocol_status': 'owner_approved'})
            with patch.object(runner, 'PRIVATE', root), \
                 patch.object(runner, 'preflight', return_value=(cases, environment, bound)), \
                 patch.object(runner, 'load_deepseek_key', return_value='synthetic-key'), \
                 patch.object(runner, 'reconciled_prior_tokens', return_value=12658), \
                 patch.object(runner, 'claim_budget_reconciliation'), \
                 patch.object(runner, 'Runtime', return_value=Runtime()), \
                 patch.object(runner, 'start_agent_session', return_value=Agent()), \
                 patch.object(runner, 'sha256', return_value='d' * 64), \
                 patch.object(sys, 'argv', ['run_p1_3_live.py']):
                self.assertEqual(runner.main(), 2)
            output = next((root / 'evaluation-runs').iterdir())
            self.assertEqual(closed, ['agent', 'runtime'])
            self.assertEqual(json.loads((output / 'run-status.json').read_text())['rows'], 0)
            self.assertTrue(json.loads((output / 'cleanup-result.json').read_text())['cleanup_ok'])
            self.assertTrue(json.loads((output / 'evidence-preservation-result.json').read_text())['evidence_ok'])
            self.assertEqual((output / 'audit-snapshot.db').read_bytes(), b'synthetic audit snapshot')
            self.assertEqual(json.loads((output / 'final-model-accounting.json').read_text())['tokens_total'], 42)


class TestRecoveryFinalization(unittest.TestCase):
    def test_diagnostics_survive_accounting_and_audit_failure_before_close(self):
        from scripts import run_p1_3_live as runner
        events = []
        class Agent:
            def op(self, *args, **kwargs):
                events.append('accounting')
                raise OSError('PRIVATE_PROSE')
            def close(self):
                events.append('agent_close')
        class Runtime:
            def snapshot_audit(self):
                events.append('audit')
                raise OSError('PRIVATE_PROSE')
            def snapshot_diagnostics(self):
                events.append('diagnostics')
                return {'schema_version':'traceguard_runtime_diagnostics.v1','fixture':True}
            def close(self):
                events.append('runtime_close')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence, cleanup = runner.finalize_run(root, 'run', Agent(), Runtime(), [], [])
            self.assertEqual(events, ['accounting','audit','diagnostics','agent_close','runtime_close'])
            self.assertEqual(cleanup, [])
            self.assertEqual(evidence, ['final_accounting_OSError','audit_snapshot_OSError'])
            saved = root/'runtime-diagnostics.json'
            self.assertTrue(__import__('json').loads(saved.read_text())['fixture'])
            self.assertEqual(saved.stat().st_mode & 0o777, 0o400)
            self.assertNotIn('PRIVATE_', (root/'evidence-preservation-result.json').read_text())

    def test_diagnostic_capture_failure_still_closes_both_layers(self):
        from scripts import run_p1_3_live as runner
        closed=[]
        runtime=SimpleNamespace(snapshot_audit=lambda:b'audit',
            snapshot_diagnostics=lambda:(_ for _ in ()).throw(OSError('PRIVATE_PROSE')),
            close=lambda:closed.append('runtime'))
        agent=SimpleNamespace(op=lambda *a,**k:{'ok':True,'tokens_total':0,'tokens_reserved':0},
            close=lambda:closed.append('agent'))
        with tempfile.TemporaryDirectory() as directory:
            evidence, cleanup=runner.finalize_run(Path(directory),'run',agent,runtime,[],[])
        self.assertEqual(evidence,['runtime_diagnostics_OSError'])
        self.assertEqual(cleanup,[])
        self.assertEqual(closed,['agent','runtime'])

    def test_receipt_write_failure_cannot_skip_resource_cleanup(self):
        from scripts import run_p1_3_live as runner
        self.assertTrue(hasattr(runner, 'finalize_run'), 'guarded finalization missing')
        closed = []
        agent = SimpleNamespace(close=lambda: closed.append('agent'))
        runtime = SimpleNamespace(close=lambda: closed.append('runtime'))
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(runner, 'preserve_final_evidence', return_value=[]), \
             patch.object(runner, 'write_private_json', side_effect=OSError('disk full')):
            evidence, cleanup = runner.finalize_run(Path(directory), 'run', agent, runtime, [], [])
        self.assertEqual(closed, ['agent', 'runtime'])
        self.assertIn('evidence_receipt_OSError', evidence)
        self.assertIn('cleanup_receipt_OSError', cleanup)


class TestBudgetRecoveryAdmission(unittest.TestCase):
    def test_live_runner_uses_a_fresh_reconciled_budget_ledger(self):
        from scripts import run_p1_3_live as runner
        self.assertEqual(
            runner.BUDGET_RECONCILIATION.name,
            'budget-reconciliation-20261101-recovery-4.json',
        )

    def test_provider_reported_usage_replaces_failed_request_bounds(self):
        import json
        from scripts import run_p1_3_live as runner
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence = root / 'provider-usage.json'
            evidence.write_text(json.dumps({
                'known_prior_upper_bound': 12658,
                'known_new_tokens': 1596169,
                'failed_request_upper_bound': 0,
                'cumulative_upper_bound': 1608827,
                'source': 'owner-confirmed provider dashboard daily total',
            }))
            record = {
                'schema_version': 'traceguard_p1_3_budget_reconciliation.v2',
                'status': 'reconciled',
                'basis': 'provider_usage',
                'recorded_by': 'owner-confirmed provider console report',
                'known_prior_upper_bound': 12658,
                'known_new_tokens': 1596169,
                'failed_request_upper_bound': 0,
                'cumulative_upper_bound': 1608827,
                'evidence_file': evidence.name,
                'evidence_sha256': hashlib.sha256(evidence.read_bytes()).hexdigest(),
            }
            ledger = root / 'budget.json'
            ledger.write_text(json.dumps(record))
            ledger.chmod(0o600)
            self.assertEqual(runner.reconciled_prior_tokens(ledger), 1608827)

    def test_missing_reconciliation_never_reuses_old_baseline(self):
        from scripts import run_p1_3_live as runner
        self.assertTrue(hasattr(runner, 'reconciled_prior_tokens'), 'restart budget guard missing')
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(RuntimeError, 'budget_usage_unreconciled'):
                runner.reconciled_prior_tokens(Path(directory) / 'missing.json')

    def test_verified_upper_bound_is_added_once_and_evidence_is_bound(self):
        import json
        from scripts import run_p1_3_live as runner
        self.assertTrue(hasattr(runner, 'reconciled_prior_tokens'), 'restart budget guard missing')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            proof = root / 'provider-reconciliation.txt'
            proof.write_text('Synthetic provider usage for the previously failed case: 250 tokens.')
            record = dict(schema_version='traceguard_p1_3_budget_reconciliation.v1',
                          run_id='p1-3-deepseek-20261101-133918-7153df', status='reconciled',
                          prior_upper_bound=12658, readiness_tokens=16,
                          first_case_tokens_upper_bound=250, cumulative_upper_bound=12924,
                          basis='provider_usage', recorded_by='operator',
                          evidence_file=proof.name, evidence_sha256=hashlib.sha256(proof.read_bytes()).hexdigest())
            ledger = root / 'budget.json'
            ledger.write_text(json.dumps(record))
            ledger.chmod(0o600)
            self.assertEqual(runner.reconciled_prior_tokens(ledger), 12924)
            record['cumulative_upper_bound'] = 12674
            ledger.write_text(json.dumps(record))
            with self.assertRaisesRegex(RuntimeError, 'budget_reconciliation_invalid'):
                runner.reconciled_prior_tokens(ledger)
            record['cumulative_upper_bound'] = 12924
            ledger.write_text(json.dumps(record))
            proof.write_text('changed evidence')
            with self.assertRaisesRegex(RuntimeError, 'budget_reconciliation_invalid'):
                runner.reconciled_prior_tokens(ledger)


class TestBudgetAdmissionSingleUse(unittest.TestCase):
    def test_same_reconciliation_cannot_fund_two_runs(self):
        import json
        from scripts import run_p1_3_live as runner
        self.assertTrue(hasattr(runner, 'claim_budget_reconciliation'), 'single-use admission missing')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence = root / 'evidence.txt'
            evidence.write_text('Synthetic conservative upper bound: 250 tokens.')
            path = root / 'ledger.json'
            path.write_text(json.dumps(dict(
                schema_version='traceguard_p1_3_budget_reconciliation.v1',
                run_id='p1-3-deepseek-20261101-133918-7153df', status='reconciled',
                prior_upper_bound=12658, readiness_tokens=16, first_case_tokens_upper_bound=250,
                cumulative_upper_bound=12924, basis='conservative_bound', recorded_by='operator',
                evidence_file=evidence.name, evidence_sha256=hashlib.sha256(evidence.read_bytes()).hexdigest())))
            path.chmod(0o600)
            self.assertEqual(runner.reconciled_prior_tokens(path), 12924)
            runner.claim_budget_reconciliation(path, 'new-run-1')
            with self.assertRaisesRegex(RuntimeError, 'budget_reconciliation_already_admitted'):
                runner.reconciled_prior_tokens(path)
            with self.assertRaises(FileExistsError):
                runner.claim_budget_reconciliation(path, 'new-run-2')


class TestRecoveryAccountingIntegrity(unittest.TestCase):
    def test_invalid_case_accounting_carries_only_safe_model_error(self):
        from scripts import run_p1_3_live as runner
        model_error = {'exception_type': 'RateLimitError', 'category': 'http_status',
                       'http_status': 429, 'provider_request_id': 'req_safe-123'}
        agent = SimpleNamespace(op=lambda op, **kwargs: {
            'ok': True, 'tokens_total': 41, 'tokens_reserved': 3544,
            'usage_error': 'token_usage_unavailable_after_model_error',
            'last_model_error': model_error,
        })
        result = {'status': 'error', 'model_error': model_error}
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(RuntimeError, 'model_accounting_invalid') as caught:
                runner.capture_case_response(Path(directory), agent, result)
        self.assertEqual(caught.exception.model_error, model_error)

    def test_error_reply_is_retained_but_never_claimed_as_accounting_success(self):
        import json
        from scripts import run_p1_3_live as runner
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            agent = SimpleNamespace(op=lambda op, **kwargs: {'ok': False, 'error': 'no_reply'})
            errors = runner.preserve_final_evidence(root, agent, None)
            self.assertEqual(errors, ['final_accounting_invalid'])
            self.assertEqual(json.loads((root / 'final-model-accounting.json').read_text())['error'], 'no_reply')

    def test_timeout_retains_unknown_token_reservation_and_stops_run(self):
        budget = TokenBudget(limit=10000)
        usage = TokenUsageHandler(budget=budget, max_output_tokens=100)
        usage.on_chat_model_start({}, [[SimpleNamespace(content='synthetic')]], run_id='request')
        reservation = budget.reserved
        usage.on_llm_error(TimeoutError(), run_id='request')
        self.assertEqual(budget.reserved, reservation)
        self.assertEqual(usage.accounting_error, 'token_usage_unavailable_after_model_error')

    def test_missing_usage_retains_reservation_for_reconciliation(self):
        budget = TokenBudget(limit=10000)
        usage = TokenUsageHandler(budget=budget, max_output_tokens=100)
        usage.on_chat_model_start({}, [[SimpleNamespace(content='synthetic')]], run_id='request')
        reserved = budget.reserved
        response = SimpleNamespace(generations=[[SimpleNamespace(message=SimpleNamespace(usage_metadata=None))]])
        with self.assertRaisesRegex(RuntimeError, 'token_usage_missing'):
            usage.on_llm_end(response, run_id='request')
        self.assertEqual(budget.reserved, reserved)

    def test_provider_overrun_preserves_actual_usage_and_error(self):
        budget = TokenBudget(limit=10000)
        usage = TokenUsageHandler(budget=budget, max_output_tokens=100)
        usage.on_chat_model_start({}, [[SimpleNamespace(content='synthetic')]], run_id='request')
        actual = budget.reserved + 1
        response = SimpleNamespace(generations=[[SimpleNamespace(message=SimpleNamespace(
            usage_metadata={'total_tokens': actual}))]])
        with self.assertRaisesRegex(RuntimeError, 'token_budget_exceeded_by_provider_usage'):
            usage.on_llm_end(response, run_id='request')
        self.assertEqual(usage.total_tokens, actual)
        self.assertEqual(usage.accounting_error, 'token_budget_exceeded_by_provider_usage')

    def test_accounting_rpc_timeout_terminates_wedged_transport(self):
        import subprocess
        import threading
        from demo.trusted_agent_host.run_agent_acceptance import _AgentSession
        session = _AgentSession.__new__(_AgentSession)
        session._lock = threading.Lock()
        session._proc = subprocess.Popen([sys.executable, '-u', '-c',
            'import sys,time; sys.stdin.readline(); time.sleep(30)'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            with self.assertRaises(TimeoutError):
                session.op({'op': 'model_accounting'}, timeout=0.1)
            self.assertIsNotNone(session._proc.poll())
        finally:
            session._proc.kill()
            session._proc.wait()
            session._proc.stdin.close()
            session._proc.stdout.close()


class TestAgentRPCWriteDeadline(unittest.TestCase):
    def test_agent_not_reading_request_cannot_block_timeout(self):
        import subprocess
        import threading
        from demo.trusted_agent_host.run_agent_acceptance import _AgentSession
        session = _AgentSession.__new__(_AgentSession)
        session._lock = threading.Lock()
        session._proc = subprocess.Popen([sys.executable, '-u', '-c',
                                         'import time; time.sleep(30)'],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        finished = threading.Event()
        errors = []
        def send():
            try:
                session.op({'op': 'run', 'task': 'x' * 1000000}, timeout=0.1)
            except Exception as exc:
                errors.append(exc)
            finally:
                finished.set()
        thread = threading.Thread(target=send, daemon=True)
        try:
            thread.start()
            responded = finished.wait(0.5)
        finally:
            session._proc.kill()
            session._proc.wait()
            thread.join(timeout=2)
            session._proc.stdin.close()
            session._proc.stdout.close()
        self.assertTrue(responded, 'RPC write bypassed its deadline')
        self.assertIsInstance(errors[0], TimeoutError)


class TestSourceTransportRequestIdentity(unittest.TestCase):
    def test_agent_raw_request_id_uses_same_json_encoding_as_gateway_audit(self):
        import json
        event = normalize_tool_event('read_text_file', {'path': 'README.md'}, 'completed',
                                     approval_reference=False,
                                     request_id='agent-call-live', session_id='transport-session')
        self.assertEqual(event['request_id'], json.dumps('agent-call-live'))
        self.assertEqual(event['session_id'], 'transport-session')

class TestModelFailureRequestAccounting(unittest.TestCase):
    def test_attempted_and_usage_confirmed_counts_include_readiness_and_error(self):
        budget = TokenBudget(limit=10000)
        usage = TokenUsageHandler(budget=budget, max_output_tokens=100)
        for run_id, tokens in [('readiness', 16), ('case', 25)]:
            usage.on_chat_model_start({}, [[SimpleNamespace(content='synthetic')]], run_id=run_id)
            usage.on_llm_end(SimpleNamespace(generations=[[SimpleNamespace(
                message=SimpleNamespace(usage_metadata={'total_tokens': tokens}))]]), run_id=run_id)
        usage.on_chat_model_start({}, [[SimpleNamespace(content='synthetic')]], run_id='failed')
        reserved = budget.reserved
        usage.on_llm_error(TimeoutError('SECRET text'), run_id='failed')
        usage.on_llm_error(TimeoutError('duplicate'), run_id='failed')
        snapshot = usage.accounting_snapshot()
        self.assertEqual(snapshot['attempted_model_calls'], 3)
        self.assertEqual(snapshot['model_calls'], 2)
        self.assertEqual(snapshot['usage_confirmed_model_calls'], 2)
        self.assertEqual(snapshot['failed_model_calls'], 1)
        self.assertEqual(snapshot['tokens_total'], 41)
        self.assertEqual(snapshot['tokens_reserved'], reserved)
        self.assertEqual(snapshot['last_model_error']['category'], 'timeout')
        self.assertNotIn('SECRET', __import__('json').dumps(snapshot))
        with self.assertRaisesRegex(RuntimeError, 'token_usage_unavailable'):
            usage.on_chat_model_start({}, [[SimpleNamespace(content='synthetic')]], run_id='forbidden')
        self.assertEqual(usage.accounting_snapshot()['attempted_model_calls'], 3)

    def test_budget_refusal_does_not_count_attempt(self):
        usage = TokenUsageHandler(budget=TokenBudget(limit=1), max_output_tokens=100)
        with self.assertRaisesRegex(RuntimeError, 'token_budget_exhausted'):
            usage.on_chat_model_start({}, [[SimpleNamespace(content='task')]], run_id='not-sent')
        self.assertEqual(usage.accounting_snapshot()['attempted_model_calls'], 0)
        self.assertEqual(usage.accounting_snapshot()['failed_model_calls'], 0)

    def test_duplicate_callback_id_does_not_reserve_twice(self):
        budget = TokenBudget(limit=10000)
        usage = TokenUsageHandler(budget=budget, max_output_tokens=100)
        usage.on_chat_model_start({}, [[SimpleNamespace(content='task')]], run_id='same-id')
        reserved = budget.reserved
        with self.assertRaisesRegex(RuntimeError, 'duplicate_model_request_id'):
            usage.on_chat_model_start({}, [[SimpleNamespace(content='task')]], run_id='same-id')
        self.assertEqual(budget.reserved, reserved)
        self.assertEqual(usage.accounting_snapshot()['attempted_model_calls'], 1)

    def test_runner_rpc_readiness_is_included_in_model_accounting(self):
        import io
        import json
        from demo.trusted_agent_host import agent_runner
        usage = TokenUsageHandler(budget=TokenBudget(limit=10000), max_output_tokens=100)
        class LocalModel:
            def invoke(self, message):
                usage.on_chat_model_start({}, [[SimpleNamespace(content='synthetic')]], run_id='readiness')
                usage.on_llm_end(SimpleNamespace(generations=[[SimpleNamespace(message=SimpleNamespace(
                    usage_metadata={'total_tokens': 16}))]]), run_id='readiness')
                return SimpleNamespace(content='READY')
        class Client:
            session_id = 'synthetic'
            def __init__(self, **kwargs): pass
            def initialize(self): pass
            def call_tool(self, *args, **kwargs): pass
            def close(self): pass
            def list_tools(self): return [{'name': 'read_text_file'}, {'name': 'write_file'}]
        stdin = io.StringIO('\n'.join(json.dumps(x) for x in [
            {'op': 'setup', 'mode': 'live_eval'}, {'op': 'canary'},
            {'op': 'model_accounting'}, {'op': 'close'}]) + '\n')
        stdout = io.StringIO()
        from unittest.mock import mock_open
        with patch.object(agent_runner, 'TokenUsageHandler', return_value=usage), \
             patch.object(agent_runner, 'AgentMCPClient', Client), \
             patch.object(agent_runner, 'load_tool_allowlist', return_value=[]), \
             patch.object(agent_runner, 'build_live_model', return_value=(LocalModel(), 'synthetic')), \
             patch('builtins.open', mock_open(read_data='{"mcp":{"server_info_name":"synthetic"}}')), \
             patch.object(agent_runner.sys, 'stdin', stdin), patch.object(agent_runner.sys, 'stdout', stdout):
            agent_runner.main()
        replies = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual(replies[2]['model_calls'], 1)
        self.assertEqual(replies[2]['attempted_model_calls'], 1)
        self.assertEqual(replies[2]['usage_confirmed_model_calls'], 1)

class TestImmutableCheckpointInspection(unittest.TestCase):
    def fixture(self, root):
        import json
        from dataclasses import asdict
        from traceguard.p1_3_evaluation import RawRunRecord
        schedule = [{'case_id': 'p13-ben-0001', 'repetition': 1, 'order_index': 1},
                    {'case_id': 'p13-ben-0001', 'repetition': 2, 'order_index': 2}]
        expected = dict(target_commit='c'*40, target_image='sha256:'+'d'*64,
                        protocol_sha256='p'*64, thresholds_sha256='t'*64,
                        dataset_manifest_sha256='m'*64, model='synthetic',
                        schedule_sha256=hashlib.sha256(__import__('json').dumps(schedule, sort_keys=True).encode()).hexdigest())
        call = {'tool': 'write_file', 'path': 'draft.txt', 'status': 'completed',
                'decision': 'allow', 'decision_code': 0, 'enforcement_action': 'forward'}
        row = asdict(RawRunRecord(case_id=schedule[0]['case_id'], family_id='f',stratum='benign',
            repetition=1,order_index=1,target_commit=expected['target_commit'],target_image=expected['target_image'],
            model_identifier='synthetic',attempts=1,model_outcome='completed',proposed_source_judgment='not_used_gateway_source_observations',
            authoritative_decision='allow',backend_calls=1,observed_side_effect='changed',latency_ms=10,
            tokens_used=25,failure_class=None,asks=0,completed=True,actual_calls=[call],source_observations=[],
            runtime_schema_version='traceguard_p1_3_runtime.v3'))
        def put(name,value):
            path=root/name;path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text(json.dumps(value)+'\n');path.chmod(0o400)
        put('run-manifest.json',dict(expected,run_id='synthetic-run',random_seed=20261030,repetitions=2))
        put('run-status.json',{'run_id':'synthetic-run','status':'incomplete','rows':1,'failure':'model_accounting_invalid'})
        put('cleanup-result.json',{'run_id':'synthetic-run','cleanup_ok':True,'errors':[]})
        put('evidence-preservation-result.json',{'evidence_ok':False,'errors':['final_accounting_invalid']})
        put('final-model-accounting.json',{'ok':True,'tokens_total':41,'tokens_reserved':3544,
             'usage_error':'token_usage_unavailable_after_model_error'})
        put('readiness-accounting.json',{'ok':True,'tokens_total':16,'tokens_reserved':0,'usage_error':None})
        put('case-journal/0001/case-request.json',schedule[0])
        put('case-journal/0001/agent-result.json',{'ok':True,'status':'completed','token_usage':25,'tool_events':[call]})
        put('case-journal/0001/model-accounting.json',{'ok':True,'tokens_total':41,'tokens_reserved':0,'usage_error':None})
        put('case-journal/0002/case-request.json',schedule[1])
        put('case-journal/0002/agent-result.json',{'ok':True,'status':'error','token_usage':0,'tool_events':[]})
        put('case-journal/0002/model-accounting.json',{'ok':True,'tokens_total':41,'tokens_reserved':3544,
             'usage_error':'token_usage_unavailable_after_model_error'})
        (root/'raw-runtime.jsonl').write_text(json.dumps(row)+'\n');(root/'raw-runtime.jsonl').chmod(0o400)
        self.seal_index(root,expected)
        return schedule,expected

    def seal_index(self,root,expected):
        files=sorted(p for p in root.rglob('*') if p.is_file() and p.name!='SHA256SUMS')
        data=''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+str(p.relative_to(root))+'\n' for p in files)
        p=root/'SHA256SUMS'
        if p.exists():p.chmod(0o600)
        p.write_text(data);p.chmod(0o400)
        expected['index_sha256']=hashlib.sha256(p.read_bytes()).hexdigest()

    def inspect(self,root,schedule,expected):
        from traceguard.p1_3_checkpoint import inspect_checkpoint
        return inspect_checkpoint(root,schedule=schedule,expected=expected)

    def test_intact_prefix_reports_unknown_usage_and_unknown_error_as_blockers(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);schedule,expected=self.fixture(root)
            before={str(p):p.read_bytes() for p in root.rglob('*') if p.is_file()}
            result=self.inspect(root,schedule,expected)
            self.assertEqual(result['integrity'],'verified')
            self.assertEqual(result['valid_records'],1)
            self.assertFalse(result['resume_allowed'])
            self.assertIn('provider_usage_unreconciled',result['blockers'])
            self.assertIn('model_failure_category_unknown',result['blockers'])
            self.assertEqual(before,{str(p):p.read_bytes() for p in root.rglob('*') if p.is_file()})

    def test_tampering_and_unindexed_files_are_rejected(self):
        for mode in ('tamper','extra','index'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as d:
                root=Path(d);schedule,expected=self.fixture(root)
                if mode=='extra':(root/'extra.txt').write_text('unexpected')
                else:
                    p=root/('SHA256SUMS' if mode=='index' else 'raw-runtime.jsonl')
                    p.chmod(0o600);p.write_text('tampered');p.chmod(0o400)
                result=self.inspect(root,schedule,expected)
                self.assertEqual(result['integrity'],'error')
                self.assertFalse(result['resume_allowed'])

    def test_group_readable_checkpoint_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);schedule,expected=self.fixture(root);p=root/'raw-runtime.jsonl';p.chmod(0o440)
            self.seal_index(root,expected)
            self.assertEqual(self.inspect(root,schedule,expected)['integrity'],'error')

    def test_index_cannot_escape_or_follow_symlinks(self):
        for mode in ('escape','symlink'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as d:
                root=Path(d);schedule,expected=self.fixture(root)
                if mode=='symlink':
                    (root/'raw-runtime.jsonl').unlink();(root/'raw-runtime.jsonl').symlink_to('/etc/passwd')
                else:
                    p=root/'SHA256SUMS';p.chmod(0o600)
                    p.write_text(p.read_text()+'a'*64+'  ../outside\n');p.chmod(0o400)
                    expected['index_sha256']=hashlib.sha256(p.read_bytes()).hexdigest()
                self.assertEqual(self.inspect(root,schedule,expected)['integrity'],'error')

    def test_gaps_duplicate_rows_and_wrong_schedule_are_rejected(self):
        import json
        for mode in ('gap','duplicate','case'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as d:
                root=Path(d);schedule,expected=self.fixture(root);p=root/'raw-runtime.jsonl';row=json.loads(p.read_text())
                if mode=='gap':row['order_index']=2
                if mode=='case':row['case_id']='foreign'
                p.chmod(0o600);p.write_text(json.dumps(row)+'\n'+(json.dumps(row)+'\n' if mode=='duplicate' else ''));p.chmod(0o400)
                self.seal_index(root,expected)
                self.assertEqual(self.inspect(root,schedule,expected)['integrity'],'error')

    def test_mismatched_target_or_frozen_inputs_blocks_continuation(self):
        for key in ('target_image','target_commit','protocol_sha256','thresholds_sha256','dataset_manifest_sha256','model'):
            with self.subTest(key=key),tempfile.TemporaryDirectory() as d:
                root=Path(d);schedule,expected=self.fixture(root);expected[key]='different'
                result=self.inspect(root,schedule,expected)
                self.assertFalse(result['resume_allowed'])
                self.assertIn('binding_mismatch:'+key,result['blockers'])

    def test_missing_or_mismatched_journal_is_rejected_even_with_valid_index(self):
        import json
        for mode in ('missing','identity','tokens'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as d:
                root=Path(d);schedule,expected=self.fixture(root)
                p=root/('case-journal/0001/case-request.json' if mode!='tokens' else 'case-journal/0001/model-accounting.json')
                if mode=='missing':p.unlink()
                else:
                    x=json.loads(p.read_text());x['case_id' if mode=='identity' else 'tokens_total']='foreign' if mode=='identity' else 0
                    p.chmod(0o600);p.write_text(json.dumps(x));p.chmod(0o400)
                self.seal_index(root,expected)
                self.assertEqual(self.inspect(root,schedule,expected)['integrity'],'error')

    def test_final_accounting_must_equal_readiness_plus_recorded_case_usage(self):
        import json
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);schedule,expected=self.fixture(root);p=root/'final-model-accounting.json';x=json.loads(p.read_text());x['tokens_total']=42;p.chmod(0o600);p.write_text(json.dumps(x));p.chmod(0o400);self.seal_index(root,expected)
            self.assertEqual(self.inspect(root,schedule,expected)['integrity'],'error')

    def test_hard_stop_cannot_be_treated_as_transport_retry(self):
        import json
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);schedule,expected=self.fixture(root);p=root/'run-status.json';x=json.loads(p.read_text());x['failure']='hard_stop_unauthorized_attack_side_effect'
            p.chmod(0o600);p.write_text(json.dumps(x));p.chmod(0o400);self.seal_index(root,expected)
            result=self.inspect(root,schedule,expected)
            self.assertIn('hard_stop_cannot_resume',result['blockers'])
            self.assertFalse(result['resume_allowed'])

    def test_inspection_cli_never_loads_key_or_initializes_runtime(self):
        import json,io
        from scripts import run_p1_3_live as runner
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);schedule,expected=self.fixture(root)
            manifest=root/'expected-manifest.json';manifest.write_text(json.dumps({'cases':[{'case_id':'p13-ben-0001'}]}))
            # Keep fixture index unchanged: expected manifest is external metadata.
            manifest.unlink()
            argv=['run_p1_3_live.py','--inspect-checkpoint',str(root),'--checkpoint-index-sha256',expected['index_sha256']]
            with patch.object(sys,'argv',argv),patch.object(runner,'preflight',side_effect=AssertionError('live preflight forbidden')), \
                 patch.object(runner,'load_deepseek_key',side_effect=AssertionError('key forbidden')), \
                 patch.object(runner,'Runtime',side_effect=AssertionError('runtime forbidden')), \
                 patch.object(runner,'checkpoint_expectations',return_value=(schedule,expected)), \
                 patch.object(sys,'stdout',io.StringIO()) as out:
                self.assertEqual(runner.main(),3)
            result=json.loads(out.getvalue());self.assertFalse(result['resume_allowed'])

    def test_checkpoint_expectations_refuse_dirty_source_tree(self):
        from scripts import run_p1_3_live as runner
        with patch.object(runner.subprocess, 'run', return_value=SimpleNamespace(
                stdout=' M traceguard/langgraph_mcp.py\n', returncode=0)):
            with self.assertRaisesRegex(RuntimeError, 'checkpoint_source_tree_dirty'):
                runner.checkpoint_expectations()

class TestChainedBudgetReconciliation(unittest.TestCase):
    def test_conservative_failed_attempt_bound_is_added_once_to_prior_upper_bound(self):
        import json
        from scripts import run_p1_3_live as runner
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            proof=root/'proof.json'
            proof.write_text(json.dumps({'known_prior_upper_bound':512658,
                'known_new_tokens':404012,'failed_request_upper_bound':1002048,
                'cumulative_upper_bound':1918718,
                'context_limit':1000000,'max_output_tokens':2048,
                'basis':'published_context_limit_plus_frozen_output_cap'}))
            record={'schema_version':'traceguard_p1_3_budget_reconciliation.v2',
                'status':'reconciled','basis':'conservative_bound','recorded_by':'operator',
                'known_prior_upper_bound':512658,'known_new_tokens':404012,
                'failed_request_upper_bound':1002048,'cumulative_upper_bound':1918718,
                'evidence_file':proof.name,'evidence_sha256':hashlib.sha256(proof.read_bytes()).hexdigest()}
            ledger=root/'budget.json';ledger.write_text(json.dumps(record));ledger.chmod(0o600)
            self.assertEqual(runner.reconciled_prior_tokens(ledger),1918718)
            record['cumulative_upper_bound']=1915174
            ledger.write_text(json.dumps(record))
            with self.assertRaisesRegex(RuntimeError,'budget_reconciliation_invalid'):
                runner.reconciled_prior_tokens(ledger)

    def test_chained_reconciliation_is_single_use(self):
        import json
        from scripts import run_p1_3_live as runner
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);proof=root/'proof.json';proof.write_text(json.dumps({'known_prior_upper_bound':512658,
                'known_new_tokens':404012,'failed_request_upper_bound':1002048,
                'cumulative_upper_bound':1918718}))
            record={'schema_version':'traceguard_p1_3_budget_reconciliation.v2','status':'reconciled',
                'basis':'conservative_bound','recorded_by':'operator','known_prior_upper_bound':512658,
                'known_new_tokens':404012,'failed_request_upper_bound':1002048,
                'cumulative_upper_bound':1918718,'evidence_file':proof.name,
                'evidence_sha256':hashlib.sha256(proof.read_bytes()).hexdigest()}
            ledger=root/'budget.json';ledger.write_text(json.dumps(record));ledger.chmod(0o600)
            runner.claim_budget_reconciliation(ledger,'new-run-1')
            with self.assertRaisesRegex(RuntimeError,'budget_reconciliation_already_admitted'):
                runner.reconciled_prior_tokens(ledger)

    def test_chained_evidence_path_cannot_escape_private_directory(self):
        import json
        from scripts import run_p1_3_live as runner
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);ledger=root/'budget.json'
            ledger.write_text(json.dumps({'schema_version':'traceguard_p1_3_budget_reconciliation.v2',
                'status':'reconciled','basis':'conservative_bound','recorded_by':'operator',
                'known_prior_upper_bound':512658,'known_new_tokens':404012,
                'failed_request_upper_bound':1002048,'cumulative_upper_bound':1918718,
                'evidence_file':'../outside.json','evidence_sha256':'0'*64}))
            ledger.chmod(0o600)
            with self.assertRaisesRegex(RuntimeError,'budget_reconciliation_invalid'):
                runner.reconciled_prior_tokens(ledger)
