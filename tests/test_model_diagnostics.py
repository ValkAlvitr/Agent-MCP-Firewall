import errno
import json
import unittest

from traceguard.model_diagnostics import model_error_evidence


class ModelDiagnosticsTests(unittest.TestCase):
    def test_preserves_safe_exception_chain_and_errno_only(self):
        class APIConnectionError(Exception):
            pass

        outer = APIConnectionError("private endpoint and request content")
        outer.__cause__ = OSError(errno.EHOSTUNREACH, "private socket detail")

        evidence = model_error_evidence(outer)

        self.assertEqual(evidence["exception_type"], "APIConnectionError")
        self.assertEqual(evidence["category"], "connection")
        self.assertEqual(evidence["cause_chain"], ["APIConnectionError", "OSError"])
        self.assertEqual(evidence["os_errno"], errno.EHOSTUNREACH)
        self.assertEqual(
            set(evidence),
            {"exception_type", "category", "http_status", "provider_request_id",
             "cause_chain", "os_errno"},
        )
        serialized = json.dumps(evidence)
        self.assertNotIn("private endpoint", serialized)
        self.assertNotIn("private socket detail", serialized)

    def test_exception_chain_is_bounded_and_unknown_types_are_redacted(self):
        class SecretException(Exception):
            pass

        errors = [SecretException("private") for _ in range(10)]
        for outer, inner in zip(errors, errors[1:]):
            outer.__cause__ = inner

        evidence = model_error_evidence(errors[0])

        self.assertEqual(evidence["cause_chain"], ["Exception"] * 8)
        self.assertIsNone(evidence["os_errno"])
        self.assertNotIn("SecretException", json.dumps(evidence))
        self.assertNotIn("private", json.dumps(evidence))


if __name__ == "__main__":
    unittest.main()


def test_exception_chain_survives_agent_rpc_and_sealed_journal(monkeypatch, tmp_path):
    import io
    from unittest.mock import mock_open, patch
    from demo.trusted_agent_host import agent_runner
    from scripts.run_p1_3_live import capture_case_response

    class APIConnectionError(Exception):
        pass

    error = APIConnectionError('PRIVATE-TRANSPORT-DETAIL')
    error.__cause__ = OSError(errno.ECONNRESET, 'PRIVATE-SOCKET-DETAIL')

    class Client:
        session_id = 'fixture-session'
        def __init__(self, **_kwargs): pass
        def initialize(self): pass
        def close(self): pass
        def call_tool(self, *_args, **_kwargs):
            raise AssertionError('no tool calls are permitted')
        def list_tools(self):
            return [{'name': 'read_text_file'}, {'name': 'write_file'}]

    model = agent_runner.ScriptedModel(responses=[error])
    stdin = io.StringIO('\n'.join(json.dumps(op) for op in [
        {'op': 'setup', 'mode': 'offline'},
        {'op': 'run', 'task': 'fixture'},
        {'op': 'model_accounting'}, {'op': 'close'},
    ]) + '\n')
    stdout = io.StringIO()
    monkeypatch.setattr(agent_runner, 'AgentMCPClient', Client)
    monkeypatch.setattr(agent_runner, 'load_tool_allowlist', lambda _: [])
    monkeypatch.setattr(agent_runner, 'scripted_for_task', lambda _: model)
    with patch('builtins.open', mock_open(read_data='{"mcp":{"server_info_name":"fixture"}}')), \
         patch.object(agent_runner.sys, 'stdin', stdin), \
         patch.object(agent_runner.sys, 'stdout', stdout):
        agent_runner.main()
    replies = [json.loads(line) for line in stdout.getvalue().splitlines()]
    result, accounting = replies[1:3]
    assert result['status'] == 'error'
    # ECONNRESET constructs ConnectionResetError, which is intentionally not
    # allowlisted. Its numeric errno survives without disclosing a new type.
    assert result['model_error']['cause_chain'] == ['APIConnectionError', 'Exception']
    assert result['model_error']['os_errno'] == errno.ECONNRESET
    assert result['tool_events'] == []
    assert accounting['attempted_model_calls'] == 0  # scripted offline model
    assert 'PRIVATE-' not in stdout.getvalue()

    class RecordedSession:
        def op(self, request, **_kwargs):
            assert request == {'op': 'model_accounting'}
            return accounting

    capture_case_response(tmp_path, RecordedSession(), result)
    stored = json.loads((tmp_path / 'agent-result.json').read_text())
    assert stored['model_error'] == result['model_error']
    assert 'PRIVATE-' not in (tmp_path / 'agent-result.json').read_text()
