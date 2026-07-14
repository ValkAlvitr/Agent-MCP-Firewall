from __future__ import annotations

import json
from typing import Any

from traceguard.agent_hook import evaluate_agent_hook
from traceguard.policy_provenance import sha256_json
from traceguard.tracing import TraceRecorder


SUPPORTED_FRAMEWORKS = ("langchain", "autogen", "crewai")


def normalize_agent_framework_payload(framework: str, payload: dict[str, Any]) -> dict[str, Any]:
    framework_key = framework.strip().lower()
    if framework_key == "langchain":
        normalized = _normalize_langchain(payload)
    elif framework_key == "autogen":
        normalized = _normalize_autogen(payload)
    elif framework_key == "crewai":
        normalized = _normalize_crewai(payload)
    else:
        raise ValueError(f"unsupported agent framework: {framework}")
    normalized["framework"] = framework_key
    normalized["framework_payload_sha256"] = sha256_json(payload)
    return normalized


def evaluate_agent_framework_hook(
    framework: str,
    payload: dict[str, Any],
    *,
    policy_path: str = "policies/default.yaml",
    recorder: TraceRecorder | None = None,
) -> dict[str, Any]:
    normalized = normalize_agent_framework_payload(framework, payload)
    result = evaluate_agent_hook(normalized, policy_path=policy_path, recorder=recorder)
    result["entrypoint"] = "agent_framework_hook"
    result["framework"] = framework.strip().lower()
    result["normalized_hook"] = {
        "user_intent": normalized["user_intent"],
        "agent_plan": normalized.get("agent_plan", ""),
        "tool_call": normalized["tool_call"],
        "source_count": len(normalized.get("sources", [])),
        "framework_payload_sha256": normalized["framework_payload_sha256"],
    }
    return result


def _normalize_langchain(payload: dict[str, Any]) -> dict[str, Any]:
    tool = payload.get("tool") if isinstance(payload.get("tool"), dict) else {}
    serialized = payload.get("serialized") if isinstance(payload.get("serialized"), dict) else {}
    tool_name = _first_text(
        tool.get("name"),
        payload.get("tool_name"),
        serialized.get("name"),
        serialized.get("id", [""])[-1] if isinstance(serialized.get("id"), list) and serialized.get("id") else "",
    )
    tool_input = payload.get("tool_input", payload.get("input", tool.get("input", tool.get("arguments", {}))))
    return {
        "user_intent": _first_text(payload.get("user_intent"), _metadata(payload).get("user_intent"), "Run LangChain agent task."),
        "agent_plan": _first_text(payload.get("agent_plan"), payload.get("plan_step"), _metadata(payload).get("agent_plan"), f"Call {tool_name}."),
        "agent_id": _first_text(payload.get("agent_id"), payload.get("run_id"), "langchain-agent"),
        "sources": _sources(payload),
        "tool_call": {
            "tool": tool_name,
            "arguments": _arguments(tool_input),
            "agent_id": _first_text(payload.get("agent_id"), payload.get("run_id"), "langchain-agent"),
            "plan_step": _first_text(payload.get("agent_plan"), payload.get("plan_step"), f"Call {tool_name}."),
        },
    }


def _normalize_autogen(payload: dict[str, Any]) -> dict[str, Any]:
    tool_call = payload.get("tool_call") if isinstance(payload.get("tool_call"), dict) else {}
    function = tool_call.get("function") if isinstance(tool_call.get("function"), dict) else {}
    messages = payload.get("messages") if isinstance(payload.get("messages"), list) else []
    user_intent = _first_text(payload.get("user_intent"), _message_content(messages, "user"), "Run AutoGen task.")
    tool_name = _first_text(payload.get("tool_name"), function.get("name"), tool_call.get("name"))
    arguments = _arguments(function.get("arguments", tool_call.get("arguments", payload.get("arguments", {}))))
    agent_id = _first_text(payload.get("agent_id"), payload.get("agent"), payload.get("sender"), "autogen-agent")
    return {
        "user_intent": user_intent,
        "agent_plan": _first_text(payload.get("agent_plan"), _message_content(messages, "assistant"), f"Call {tool_name}."),
        "agent_id": agent_id,
        "sources": _sources(payload),
        "tool_call": {
            "tool": tool_name,
            "arguments": arguments,
            "agent_id": agent_id,
            "plan_step": _first_text(payload.get("agent_plan"), f"Call {tool_name}."),
        },
    }


def _normalize_crewai(payload: dict[str, Any]) -> dict[str, Any]:
    task = payload.get("task") if isinstance(payload.get("task"), dict) else {}
    agent = payload.get("agent") if isinstance(payload.get("agent"), dict) else {}
    tool_name = _first_text(payload.get("tool_name"), payload.get("tool"), payload.get("name"))
    agent_id = _first_text(agent.get("role"), agent.get("name"), payload.get("agent_id"), "crewai-agent")
    return {
        "user_intent": _first_text(payload.get("user_intent"), task.get("description"), "Run CrewAI task."),
        "agent_plan": _first_text(payload.get("agent_plan"), task.get("expected_output"), f"Call {tool_name}."),
        "agent_id": agent_id,
        "sources": _sources(payload),
        "tool_call": {
            "tool": tool_name,
            "arguments": _arguments(payload.get("tool_input", payload.get("arguments", {}))),
            "agent_id": agent_id,
            "plan_step": _first_text(payload.get("agent_plan"), task.get("expected_output"), f"Call {tool_name}."),
        },
    }


def _metadata(payload: dict[str, Any]) -> dict[str, Any]:
    metadata = payload.get("metadata")
    return metadata if isinstance(metadata, dict) else {}


def _sources(payload: dict[str, Any]) -> list[dict[str, Any]]:
    raw = payload.get("sources", [])
    if isinstance(raw, list):
        return [source for source in raw if isinstance(source, dict)]
    return []


def _arguments(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return {}
        try:
            decoded = json.loads(text)
        except json.JSONDecodeError:
            return {"input": raw}
        return decoded if isinstance(decoded, dict) else {"input": decoded}
    return {"input": raw}


def _message_content(messages: list[Any], role: str) -> str:
    for message in reversed(messages):
        if not isinstance(message, dict):
            continue
        if str(message.get("role") or "").lower() == role:
            return str(message.get("content") or "")
    return ""


def _first_text(*values: Any) -> str:
    for value in values:
        text = str(value or "").strip()
        if text:
            return text
    return ""
