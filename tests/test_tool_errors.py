import copy
import hashlib
import json
from pathlib import Path

import pytest

from traceguard.mcp_diagnostics import mcp_error_evidence


def failure_receipt(**changes):
    result = {
        "schema_version": "traceguard_gateway_tool_failure.v1",
        "session_id": "session", "request_id": '"request"',
        "trace_id": "trace", "gateway_call_id": "call",
        "tool": "read_text_file", "path_sha256": hashlib.sha256(b"missing.txt").hexdigest(),
        "decision": "allow", "decision_code": 0, "enforcement_action": "forward",
        "backend_execution_status": "failed", "error_kind": "not_found",
        "backend_response_sha256": "a" * 64,
    }
    result.update(changes)
    return result


@pytest.mark.parametrize("kind", ["not_found", "permission_denied", "path_rejected"])
def test_recovery_requires_known_read_error_and_explicit_enable(kind):
    from traceguard.tool_errors import is_recoverable_read_error, model_tool_error_payload
    evidence = mcp_error_evidence("mcp_tool_error", error_kind=kind)
    assert is_recoverable_read_error("read_text_file", evidence, enabled=True)
    assert not is_recoverable_read_error("read_text_file", evidence, enabled=False)
    assert not is_recoverable_read_error("write_file", evidence, enabled=True)
    assert model_tool_error_payload(kind) == json.dumps(
        {"tool_error": True, "error_kind": kind}, separators=(",", ":"))


@pytest.mark.parametrize("evidence", [None, {}, True,
    mcp_error_evidence("mcp_tool_error", error_kind="unknown"),
    mcp_error_evidence("mcp_tool_error"),
    {**mcp_error_evidence("mcp_tool_error", error_kind="not_found"), "text": "SECRET"}])
def test_malformed_or_unknown_error_cannot_recover(evidence):
    from traceguard.tool_errors import is_recoverable_read_error
    assert not is_recoverable_read_error("read_text_file", evidence, enabled=True)


def test_contract_bytes_match_docs_and_receipt_round_trips():
    from traceguard.tool_errors import validate_tool_failure
    root = Path(__file__).resolve().parents[1]
    assert (root / "traceguard/data/gateway_tool_failure_contract.json").read_bytes() == (
        root / "docs/superpowers/specs/2026-11-04-p1-3-tool-failure-contract.json").read_bytes()
    event = failure_receipt()
    assert validate_tool_failure(event) == event


@pytest.mark.parametrize("change", [
    {"decision_code": False}, {"decision": "block"}, {"enforcement_action": "block"},
    {"backend_execution_status": "completed"}, {"path_sha256": "bad"},
    {"error_kind": "invented"}, {"session_id": ""}, {"text": "SECRET"},
])
def test_receipt_rejects_contradictory_or_content_fields(change):
    from traceguard.tool_errors import validate_tool_failure
    with pytest.raises(ValueError):
        validate_tool_failure(failure_receipt(**change))


def test_gateway_failure_receipt_is_authoritative_and_content_free():
    from traceguard.mcp_proxy import MCPGuardProxy
    from traceguard.mcp_stdio import MCPStdioProxy
    from traceguard.runtime import TraceGuardRuntime
    from traceguard.policy_provenance import sha256_json
    from traceguard.tool_errors import validate_tool_failure

    class Backend:
        def request(self, request):
            self.response = {"jsonrpc": "2.0", "id": request["id"], "result": {
                "isError": True, "content": [{"type": "text", "text": "PRIVATE_EXCEPTION"}],
                "_meta": {"traceguard": {"error_kind": "not_found", "decision": "block"}}}}
            return copy.deepcopy(self.response)

    backend = Backend()
    runtime = TraceGuardRuntime(policy_path="policies/default.yaml")
    proxy = MCPStdioProxy(guard=MCPGuardProxy(runtime=runtime), backend=backend,
                         user_request="Read missing.txt.", transport_session_id="session")
    response = proxy.handle_request({"jsonrpc": "2.0", "id": "request", "method": "tools/call",
                                    "params": {"name": "read_text_file", "arguments": {"path": "missing.txt"}}})
    assert response["result"]["isError"] is True
    events = [e.payload for e in runtime.recorder.events if e.event_type == "gateway_tool_failure"]
    assert len(events) == 1
    event = validate_tool_failure(events[0])
    assert event["decision"] == "allow" and event["decision_code"] == 0
    assert event["path_sha256"] == hashlib.sha256(b"missing.txt").hexdigest()
    assert event["backend_response_sha256"] == sha256_json(backend.response)
    assert "PRIVATE_EXCEPTION" not in json.dumps(event)
    assert "PRIVATE_EXCEPTION" not in json.dumps(response)
