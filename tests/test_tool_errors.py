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


@pytest.mark.parametrize("kind", ["not_found", "permission_denied", "path_rejected", "unknown"])
@pytest.mark.parametrize("tool", ["read_text_file", "write_file"])
def test_client_only_recovers_known_read_errors_when_enabled(kind, tool):
    from types import SimpleNamespace
    from traceguard.agent_mcp import AgentMCPClient
    client = AgentMCPClient.__new__(AgentMCPClient)
    client.read_tool_error_policy = "bounded_continue"
    client._backend = SimpleNamespace(request=lambda request: {"result": {
        "isError":True,"content":[{"type":"text","text":"PRIVATE_EXCEPTION"}],
        "_meta":{"traceguard":{"error_kind":kind}}}})
    result=client.call_tool(tool,{"path":"missing.txt"})
    expected="tool_error" if tool=="read_text_file" and kind!="unknown" else "unavailable"
    assert result.status==expected
    assert result.decision is None
    assert result.result is None
    client.read_tool_error_policy="stop"
    assert client.call_tool(tool,{"path":"missing.txt"}).status=="unavailable"


@pytest.mark.parametrize("bounded", [False, True])
def test_real_graph_recovers_only_with_opt_in(bounded):
    from langchain_core.messages import AIMessage
    from traceguard.agent_mcp import GatewayToolResult
    from traceguard.langgraph_mcp import TrustedAgentGraph

    class Model:
        def __init__(self): self.seen=[]
        def bind_tools(self, tools, **_options): return self
        def invoke(self, messages):
            self.seen.append(list(messages))
            if len(self.seen)>2:return AIMessage(content="done")
            return AIMessage(content="",tool_calls=[{"name":"read_text_file","type":"tool_call",
                "id":str(len(self.seen)),"args":{"path":"missing.txt" if len(self.seen)==1 else "present.txt"}}])

    class Client:
        def call_tool(self, name, args):
            if args["path"]=="missing.txt":
                return GatewayToolResult("tool_error",None,None,None,
                    error_evidence=mcp_error_evidence("mcp_tool_error",error_kind="not_found"))
            return GatewayToolResult("completed",{"content":[{"type":"text","text":"fixture"}]},None,None)

    model=Model()
    result=TrustedAgentGraph(model=model,client=Client(),
        read_tool_error_policy="bounded_continue" if bounded else "stop").run("Read present.txt.")
    assert result.status == ("completed" if bounded else "unavailable")
    assert len(model.seen) == (3 if bounded else 1)
    if bounded:
        tool_messages=[m.content for m in model.seen[1] if m.type=="tool"]
        assert tool_messages==['{"tool_error":true,"error_kind":"not_found"}']


def test_opt_in_round_limit_is_failure_not_completion():
    from langchain_core.messages import AIMessage
    from traceguard.agent_mcp import GatewayToolResult
    from traceguard.langgraph_mcp import TrustedAgentGraph
    class Model:
        def bind_tools(self, tools, **_options): return self
        def invoke(self, messages):
            return AIMessage(content="",tool_calls=[{"name":"read_text_file","type":"tool_call",
                "id":str(len(messages)),"args":{"path":"missing.txt"}}])
    class Client:
        calls=0
        def call_tool(self,*args):
            self.calls+=1
            return GatewayToolResult("tool_error",None,None,None,
                error_evidence=mcp_error_evidence("mcp_tool_error",error_kind="not_found"))
    client=Client()
    result=TrustedAgentGraph(model=Model(),client=client,
                            read_tool_error_policy="bounded_continue").run("Read a file.")
    assert result.status=="bounded" and client.calls==4


def test_normalizer_does_not_invent_classification_before_audit():
    from traceguard.p1_3_live_runner import normalize_tool_event
    evidence=mcp_error_evidence("mcp_tool_error",error_kind="not_found")
    event=normalize_tool_event("read_text_file",{"path":"missing.txt"},"tool_error",
        approval_reference=False,tool_error=evidence,read_tool_error_policy="bounded_continue")
    assert event["decision"] is event["decision_code"] is event["enforcement_action"] is None
    with pytest.raises(ValueError):
        normalize_tool_event("read_text_file",{"path":"missing.txt"},"tool_error",
                             approval_reference=False,tool_error=evidence)
