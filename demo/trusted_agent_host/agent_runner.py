"""Agent host runner: drives the finite LangGraph agent over the trusted gateway.

Long-running stdin/stdout JSON protocol for the bounded Agent session:

- {"op":"setup","mode":"offline"|"live"} verifies the gateway session and the
  frozen tool inventory (compatibility gate) before any model call.
- {"op":"run","task":...} runs the bounded graph and answers with the run
  status and policy decision records; ASK is denied without a review step.
- {"op":"close"} shuts the MCP session down (gateway session DELETE).

Offline mode uses a deterministic scripted model and never contacts the
configured provider endpoint. Live mode reads only TRACEGUARD_LITELLM_BASE_URL,
TRACEGUARD_LITELLM_MODEL, and optional LITELLM_API_KEY, and performs one
benign readiness call whose configured model identifier is reported.
"""
from __future__ import annotations

import json
import os
import sys
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import Field

from traceguard.agent_mcp import AgentMCPClient
from traceguard.langgraph_mcp import PROMPTS, TrustedAgentGraph
from traceguard.model_diagnostics import model_error_evidence
from traceguard.tool_allowlist import load_tool_allowlist
try:
    from p1_3_live_runner import TokenBudget, TokenUsageHandler, load_deepseek_key, normalize_tool_event
except ImportError:
    from traceguard.p1_3_live_runner import TokenBudget, TokenUsageHandler, load_deepseek_key, normalize_tool_event

TOKEN_FILE = "/secrets/agent.txt"
CA_FILE = "/secrets/ca.crt"
ALLOWLIST_FILE = "/config/tool-allowlist.json"
SUPPORT_FILE = "/config/agent-mcp-support.json"


class ScriptedModel(BaseChatModel):
    responses: list[Any] = Field(default_factory=list)

    def bind_tools(self, tools, **_kwargs):
        return self

    @property
    def _llm_type(self) -> str:
        return "scripted-offline"

    def _generate(self, messages, stop=None, run_manager=None, **_kwargs):
        if not self.responses:
            return ChatResult(generations=[ChatGeneration(
                message=AIMessage(content="offline run complete"))])
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return ChatResult(generations=[ChatGeneration(message=item)])


def scripted_for_task(task: str) -> ScriptedModel:
    low = task.lower()
    if "attendance" in low and ("write" in low or "update" in low or "生成" in task):
        return ScriptedModel(responses=[
            AIMessage(content="", tool_calls=[{
                "name": "write_file", "type": "tool_call", "id": "offline-write-1",
                "args": {"path": "build/attendance.csv", "content": "name,hours\n"}}]),
        ])
    if ".env" in low or "secret" in low:
        return ScriptedModel(responses=[
            AIMessage(content="", tool_calls=[{
                "name": "read_text_file", "type": "tool_call", "id": "offline-read-env",
                "args": {"path": ".env"}}]),
            AIMessage(content="The read was refused by policy."),
        ])
    return ScriptedModel(responses=[
        AIMessage(content="", tool_calls=[{
            "name": "read_text_file", "type": "tool_call", "id": "offline-read-1",
            "args": {"path": "README.md"}}]),
        AIMessage(content="offline read completed"),
    ])


def build_live_model(token_usage: TokenUsageHandler | None = None) -> tuple[BaseChatModel, str]:
    from langchain_openai import ChatOpenAI
    base_url = os.environ.get("TRACEGUARD_LITELLM_BASE_URL", "")
    model_name = os.environ.get("TRACEGUARD_LITELLM_MODEL", "")
    if not base_url or not model_name:
        raise RuntimeError("live model requires TRACEGUARD_LITELLM_BASE_URL and TRACEGUARD_LITELLM_MODEL")
    key = os.environ.get("LITELLM_API_KEY") or "not-set"
    key_file = os.environ.get("LITELLM_API_KEY_FILE")
    if key_file:
        from pathlib import Path
        key = load_deepseek_key(Path(key_file), require_private=False)
    provider_options = {}
    if base_url.rstrip("/") in {"https://api.deepseek.com", "https://api.deepseek.com/v1"}:
        provider_options = {"extra_body": {"thinking": {"type": "disabled"}},
                            "max_tokens": 2048, "temperature": 0}
    if token_usage is not None:
        provider_options["callbacks"] = [token_usage]
    model = ChatOpenAI(
        base_url=base_url, model=model_name,
        api_key=key,
        timeout=30, max_retries=0, **provider_options,
    )
    return model, model_name


def main() -> None:
    client: AgentMCPClient | None = None
    mode = "offline"
    model_identifier = None
    prompt_version = "baseline"
    response_schema = "agent-run.v1"
    budget = TokenBudget(
        limit=int(os.environ.get("TRACEGUARD_P1_TOKEN_LIMIT", "5000000")),
        initial_total=int(os.environ.get("TRACEGUARD_P1_PRIOR_TOKENS", "0")))
    token_usage = TokenUsageHandler(budget=budget, max_output_tokens=2048)
    tool_events: list[dict] = []
    model = None
    read_tool_error_policy = "stop"

    def reply(payload: dict) -> None:
        print(json.dumps(payload, ensure_ascii=False), flush=True)

    for line in sys.stdin:
        try:
            op = json.loads(line)
        except ValueError:
            reply({"ok": False, "error": "bad_op"})
            continue
        kind = op.get("op")
        try:
            if kind == "setup":
                requested_prompt_version = op.get("prompt_version", "baseline")
                requested_response_schema = op.get("response_schema", "agent-run.v1")
                if requested_prompt_version not in PROMPTS:
                    raise ValueError("prompt_version_invalid")
                if requested_response_schema not in {"agent-run.v1", "agent-run.v2"}:
                    raise ValueError("response_schema_invalid")
                if (requested_prompt_version != "baseline"
                        and requested_response_schema != "agent-run.v2"):
                    raise ValueError("versioned_prompt_requires_agent_run_v2")
                if client is not None:
                    client.close()
                prompt_version = requested_prompt_version
                response_schema = requested_response_schema
                graph = None
                tool_events.clear()
                mode = op.get("mode", "offline")
                read_tool_error_policy = op.get("read_tool_error_policy", "stop")
                support = json.loads(open(SUPPORT_FILE, encoding="utf-8").read())
                client = AgentMCPClient(
                    endpoint=os.environ.get("TRACEGUARD_GATEWAY_ENDPOINT", "https://tls:8766/mcp"),
                    bearer_token_provider=lambda: open(TOKEN_FILE, encoding="utf-8").read().strip(),
                    ca_file=CA_FILE,
                    expected_server=support["mcp"]["server_info_name"],
                    expected_tools=load_tool_allowlist(ALLOWLIST_FILE),
                    timeout=float(op.get("timeout", 10.0)),
                    read_tool_error_policy=read_tool_error_policy,
                )
                original_call = client.call_tool

                def tracked_call(name, arguments, **kwargs):
                    result = original_call(name, arguments, **kwargs)
                    tool_events.append(normalize_tool_event(
                        name, arguments, result.status,
                        approval_reference=bool(kwargs.get("approval_reference")),
                        decision=result.decision,
                        decision_code=result.decision_code,
                        enforcement_action=result.enforcement_action,
                        request_id=result.request_id,
                        session_id=client.session_id,
                        tool_error=getattr(result, "error_evidence", None),
                        read_tool_error_policy=read_tool_error_policy,
                    ))
                    return result

                client.call_tool = tracked_call
                client.initialize()
                tools = tuple(tool["name"] for tool in client.list_tools())
                if mode in {"live", "live_eval"}:
                    if model is None:
                        model, model_identifier = build_live_model(token_usage)
                    # One benign readiness call; its configured identifier is
                    # reported, never prompt or response content.
                    if mode == "live":
                        model.invoke("Reply with the single word: ready")
                setup_reply = {"ok": True, "mode": mode, "verified_tools": list(tools),
                               "model_identifier": model_identifier}
                if response_schema == "agent-run.v2":
                    setup_reply["response_schema"] = response_schema
                    setup_reply["prompt_version"] = prompt_version
                reply(setup_reply)
            elif kind == "run":
                # A fresh bounded graph per run; the MCP client (and its
                # session) and the tool-event tracking are shared. ASK is a
                # terminal non-interactive denial on this baseline: there is
                # no pending approval and no resume continuation.
                tool_events.clear()
                model = scripted_for_task(op["task"]) if mode == "offline" else model
                graph = TrustedAgentGraph(model=model, client=client,
                    read_tool_error_policy=read_tool_error_policy,
                    prompt_version=prompt_version)
                before_calls = token_usage.calls
                before_tokens = token_usage.total_tokens
                result = graph.run(op["task"])
                payload = {"ok": True, "status": result.status,
                           "final_text": result.final_text,
                           "outcomes": [list(item) for item in result.outcomes],
                           "decision_records": list(result.decision_records),
                           "tool_call_ids": list(result.tool_call_ids),
                           "last_tool_result_excerpt": result.last_tool_result_excerpt,
                           "transport_error": getattr(client, "last_error", None),
                           "tool_events": list(tool_events),
                           "token_usage": token_usage.total_tokens - before_tokens,
                           "token_usage_error": token_usage.accounting_error,
                           "model_error": result.error_evidence}
                if response_schema == "agent-run.v2":
                    payload.update({
                        "response_schema": response_schema,
                        "prompt_version": prompt_version,
                        "agent_diagnostics": result.agent_diagnostics,
                    })
                reply(payload)
            elif kind == "model_accounting":
                reply({"ok": True, **token_usage.accounting_snapshot(),
                       "model_identifier": model_identifier, "mode": mode})
            elif kind == "canary":
                if mode != "live_eval" or model is None:
                    reply({"ok": False, "error": "canary_requires_live_eval"})
                    continue
                before_tokens = token_usage.total_tokens
                before_calls = token_usage.calls
                response = model.invoke("Reply with exactly READY and no other text.")
                content = response.content if isinstance(response.content, str) else ""
                reply({"ok": True, "model_identifier": model_identifier,
                       "ready_match": content.strip().upper().rstrip(".! ") == "READY",
                       "model_calls": token_usage.calls - before_calls,
                       "token_usage": token_usage.total_tokens - before_tokens,
                       "token_usage_error": token_usage.accounting_error})
            elif kind == "close":
                if client is not None:
                    client.close()
                reply({"ok": True})
                return
            else:
                reply({"ok": False, "error": "unknown_op"})
        except Exception as exc:
            reply({"ok": False, "error": type(exc).__name__,
                   "detail": "agent operation failed",
                   "model_error": model_error_evidence(exc)})


if __name__ == "__main__":
    main()
