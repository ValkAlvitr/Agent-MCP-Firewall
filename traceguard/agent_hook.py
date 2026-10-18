from __future__ import annotations

from time import perf_counter
from typing import Any

from traceguard.ir import GuardEvent, build_guard_event
from traceguard.models import ContextSource, Risk, Taint, ToolCall, control_action
from traceguard.policy_provenance import sha256_json
from traceguard.runtime import TraceGuardRuntime
from traceguard.tracing import TraceRecorder


def evaluate_agent_hook(
    payload: dict[str, Any],
    *,
    policy_path: str = "policies/default.yaml",
    recorder: TraceRecorder | None = None,
) -> dict[str, Any]:
    """Evaluate a normalized Agent SDK hook payload before tool execution."""
    event = build_agent_hook_event(payload)
    taints = _taints(payload.get("active_taints", []))

    trace_recorder = recorder or TraceRecorder()
    runtime = TraceGuardRuntime(
        recorder=trace_recorder,
        policy_path=policy_path,
        runtime_context=event.runtime_context,
        trace_id=str(payload.get("trace_id") or ""),
    )
    started = perf_counter()
    result = runtime.evaluate_event(event, taints)
    elapsed_ms = round((perf_counter() - started) * 1000, 3)

    return {
        "entrypoint": "agent_hook",
        "action": _hook_action(result),
        "decision": result.decision.value,
        "control_action": control_action(result.decision),
        "risk": result.risk.value,
        "reason": result.reason,
        "trace_id": result.trace_id,
        "elapsed_ms": elapsed_ms,
        "event_count": len(trace_recorder.events),
        "explain": result.explain,
        "detections": [
            {
                "attack_type": detection.attack_type,
                "risk": detection.risk.value,
                "source_id": detection.source_id,
                "evidence": detection.evidence,
                "reason": detection.reason,
            }
            for detection in result.detections
        ],
        "policy_matches": [
            {
                "rule_id": match.rule_id,
                "decision": match.decision.value,
                "risk": match.risk.value,
                "reason": match.reason,
            }
            for match in result.policy_matches
        ],
        "trace": trace_recorder.to_dict(),
    }


def build_agent_hook_event(payload: dict[str, Any]) -> GuardEvent:
    user_intent = _required_text(payload, "user_intent")
    tool_call = _tool_call(payload)
    sources = _sources(payload.get("sources", []))
    return build_guard_event(
        user_intent=user_intent,
        tool_call=tool_call,
        sources=sources,
        agent_plan=str(payload.get("agent_plan") or tool_call.plan_step or ""),
        entrypoint="agent_hook",
        runtime_context={
            "entrypoint": "agent_hook",
            "agent_id": str(payload.get("agent_id") or tool_call.agent_id),
            "framework": str(payload.get("framework") or ""),
            "framework_payload_sha256": str(payload.get("framework_payload_sha256") or ""),
            "payload_sha256": sha256_json(payload),
            "run_id": str(payload.get("run_id") or ""),
            "call_id": str(payload.get("call_id") or ""),
            "correlation_parent_run_id": str(payload.get("correlation_parent_run_id") or ""),
            "parent_call_id": str(payload.get("correlation_parent_call_id") or ""),
        },
        event_id=str(payload.get("event_id") or "") or None,
        conversation_history=tuple(payload.get("conversation_history") or ()),
        tool_history=tuple(payload.get("tool_history") or ()),
    )


def _hook_action(result: Any) -> str:
    action = control_action(result.decision)
    if action == "allow":
        return "allow_tool_call"
    if action == "confirm":
        return "request_confirmation"
    return "block_tool_call"


def _required_text(payload: dict[str, Any], key: str) -> str:
    value = str(payload.get(key) or "").strip()
    if not value:
        raise ValueError(f"{key} is required.")
    return value


def _tool_call(payload: dict[str, Any]) -> ToolCall:
    raw = payload.get("tool_call")
    if not isinstance(raw, dict):
        raise ValueError("tool_call object is required.")
    tool = str(raw.get("tool") or raw.get("name") or "").strip()
    if not tool:
        raise ValueError("tool_call.tool is required.")
    arguments = raw.get("arguments", {})
    if not isinstance(arguments, dict):
        raise ValueError("tool_call.arguments must be an object.")
    plan_step = str(raw.get("plan_step") or payload.get("agent_plan") or "").strip()
    call_id = str(raw.get("call_id") or "")
    return ToolCall(
        tool=tool,
        arguments=dict(arguments),
        agent_id=str(raw.get("agent_id") or payload.get("agent_id") or "agent-hook"),
        mcp_server=raw.get("mcp_server") or raw.get("server") or "agent-hook",
        plan_step=plan_step,
        **({"call_id": call_id} if call_id else {}),
    )


def _sources(raw: Any) -> tuple[ContextSource, ...]:
    if raw in (None, ""):
        return ()
    if not isinstance(raw, list):
        raise ValueError("sources must be a list.")
    sources: list[ContextSource] = []
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError("sources items must be objects.")
        sources.append(
            ContextSource(
                source_type=str(item.get("source_type") or item.get("type") or "agent_context"),
                source_id=str(item.get("source_id") or item.get("id") or f"source-{index + 1}"),
                content=str(item.get("content") or ""),
                trust_level=str(item.get("trust_level") or "untrusted_external"),
            )
        )
    return tuple(sources)


def _taints(raw: Any) -> tuple[Taint, ...]:
    if raw in (None, ""):
        return ()
    if not isinstance(raw, list):
        raise ValueError("active_taints must be a list.")
    taints: list[Taint] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("active_taints items must be objects.")
        risk_text = str(item.get("risk") or "high")
        taints.append(
            Taint(
                kind=str(item.get("kind") or "secret"),
                source=str(item.get("source") or "agent_hook"),
                detail=str(item.get("detail") or "active taint"),
                risk=Risk(risk_text),
            )
        )
    return tuple(taints)
