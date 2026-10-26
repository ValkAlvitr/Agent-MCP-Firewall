"""Agent host runner: drives the finite LangGraph agent over the trusted gateway.

Long-running stdin/stdout JSON protocol so pending approvals stay in process
memory (never in reports, argv, environment, checkpoints, or logs):

- {"op":"setup","mode":"offline"|"live"} verifies the gateway session and the
  frozen tool inventory (compatibility gate) before any model call.
- {"op":"run","task":...} runs the bounded graph and answers with the run
  status; an ASK answers "pending_review" with the approval id only.
- {"op":"resume","approval_id":...} resends the exact in-memory call once.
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
from traceguard.langgraph_mcp import TrustedAgentGraph
from traceguard.tool_allowlist import load_tool_allowlist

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


def build_live_model() -> tuple[BaseChatModel, str]:
    from langchain_openai import ChatOpenAI
    base_url = os.environ.get("TRACEGUARD_LITELLM_BASE_URL", "")
    model_name = os.environ.get("TRACEGUARD_LITELLM_MODEL", "")
    if not base_url or not model_name:
        raise RuntimeError("live model requires TRACEGUARD_LITELLM_BASE_URL and TRACEGUARD_LITELLM_MODEL")
    model = ChatOpenAI(
        base_url=base_url, model=model_name,
        api_key=os.environ.get("LITELLM_API_KEY") or "not-set",
        timeout=30, max_retries=0,
    )
    return model, model_name


def main() -> None:
    graph: TrustedAgentGraph | None = None
    client: AgentMCPClient | None = None
    mode = "offline"
    model_calls = 0
    model_identifier = None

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
                mode = op.get("mode", "offline")
                support = json.loads(open(SUPPORT_FILE, encoding="utf-8").read())
                client = AgentMCPClient(
                    endpoint=os.environ.get("TRACEGUARD_GATEWAY_ENDPOINT", "https://tls:8766/mcp"),
                    bearer_token_provider=lambda: open(TOKEN_FILE, encoding="utf-8").read().strip(),
                    ca_file=CA_FILE,
                    expected_server=support["mcp"]["server_info_name"],
                    expected_tools=load_tool_allowlist(ALLOWLIST_FILE),
                    timeout=float(op.get("timeout", 10.0)),
                )
                client.initialize()
                tools = tuple(tool["name"] for tool in client.list_tools())
                if mode == "live":
                    model, model_identifier = build_live_model()
                    # One benign readiness call; its configured identifier is
                    # reported, never prompt or response content.
                    model.invoke("Reply with the single word: ready")
                    model_calls += 1
                reply({"ok": True, "mode": mode, "verified_tools": list(tools),
                       "model_identifier": model_identifier})
            elif kind == "run":
                # A fresh bounded graph per run; the MCP client (and its
                # session) and the pending-approval tracking are shared.
                model = scripted_for_task(op["task"]) if mode == "offline" else model
                graph = TrustedAgentGraph(model=model, client=client)
                model_calls += 1 if mode == "live" else 0
                result = graph.run(op["task"])
                payload = {"ok": True, "status": result.status,
                           "final_text": result.final_text,
                           "outcomes": [list(item) for item in result.outcomes],
                           "tool_call_ids": list(result.tool_call_ids),
                           "last_tool_result_excerpt": result.last_tool_result_excerpt,
                           "transport_error": getattr(client, "last_error", None)}
                if result.pending is not None:
                    payload["pending"] = {
                        "approval_id": result.pending.approval_id,
                        "trace_id": result.pending.trace_id,
                    }
                reply(payload)
            elif kind == "resume":
                if graph is None:
                    reply({"ok": False, "error": "not_initialized"})
                    continue
                result = graph.resume_pending(op.get("approval_id"))
                reply({"ok": True, "status": result.status,
                       "outcomes": [list(item) for item in result.outcomes]})
            elif kind == "model_accounting":
                reply({"ok": True, "model_calls": model_calls,
                       "model_identifier": model_identifier, "mode": mode})
            elif kind == "close":
                if client is not None:
                    client.close()
                reply({"ok": True})
                return
            else:
                reply({"ok": False, "error": "unknown_op"})
        except Exception as exc:
            reply({"ok": False, "error": type(exc).__name__,
                   "detail": str(exc)[:200]})


if __name__ == "__main__":
    main()
