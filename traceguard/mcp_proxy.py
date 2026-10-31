from __future__ import annotations

from typing import Any

from traceguard.attribution import redact_evidence
from traceguard.ir import build_guard_event
from traceguard.detectors import detect_sources
from traceguard.mcp_provenance import tool_provenance
from traceguard.models import (ContextSource, GuardResult, Risk, Taint, ToolCall,
                               control_action, decision_code, enforcement_action)
from traceguard.runtime import TraceGuardRuntime


class MCPGuardProxy:
    """JSON-RPC shaped adapter for future MCP-in-the-middle integration."""

    def __init__(self, runtime: TraceGuardRuntime | None = None) -> None:
        self.runtime = runtime or TraceGuardRuntime()

    def guard_tool_call(
        self,
        request: dict[str, Any],
        *,
        user_request: str,
        sources: tuple[ContextSource, ...] = (),
        mcp_server: str | None = None,
        taints: tuple[Taint, ...] = (),
        tool_history: tuple[dict[str, Any], ...] = (),
    ) -> dict[str, Any]:
        guard_response, _result, _call = self.guard_tool_call_with_result(
            request,
            user_request=user_request,
            sources=sources,
            mcp_server=mcp_server,
            taints=taints,
            tool_history=tool_history,
        )
        return guard_response

    def guard_tool_call_with_result(
        self,
        request: dict[str, Any],
        *,
        user_request: str,
        sources: tuple[ContextSource, ...] = (),
        mcp_server: str | None = None,
        taints: tuple[Taint, ...] = (),
        tool_history: tuple[dict[str, Any], ...] = (),
        agent_id: str = "main-agent",
        parent_call_id: str = "",
    ) -> tuple[dict[str, Any], GuardResult, ToolCall]:
        params = request.get("params", {})
        tool_name = params.get("name") or params.get("tool") or request.get("method", "unknown")
        arguments = params.get("arguments") or params.get("args") or {}
        plan_step = str(params.get("plan_step") or params.get("_traceguard_plan_step") or "")
        call = ToolCall(tool=str(tool_name), arguments=dict(arguments), agent_id=agent_id, mcp_server=mcp_server, plan_step=plan_step)
        event = build_guard_event(
            user_intent=user_request,
            tool_call=call,
            sources=sources,
            agent_plan=plan_step,
            entrypoint="mcp_proxy",
            runtime_context={"entrypoint": "mcp_proxy", "mcp_server": mcp_server or "", "agent_id": agent_id, "parent_call_id": parent_call_id},
            tool_history=tool_history,
        )
        result = self.runtime.evaluate_event(event, taints)
        action = {"allow": "forward", "ask_user": "deny", "block": "deny"}[result.decision.value]
        return {
            "jsonrpc": request.get("jsonrpc", "2.0"),
            "id": request.get("id"),
            "trace_id": result.trace_id,
            "action": action,
            "control_action": control_action(result.decision),
            "decision": result.decision.value,
            "decision_code": decision_code(result.decision),
            "enforcement_action": enforcement_action(result.decision),
            "risk": result.risk.value,
            "reason": result.reason,
            "explain": result.explain,
            "policy_matches": [
                {
                    "rule_id": match.rule_id,
                    "decision": match.decision.value,
                    "risk": match.risk.value,
                    "reason": match.reason,
                }
                for match in result.policy_matches
            ],
        }, result, call

    def scan_tools_list(
        self,
        response: dict[str, Any] | None,
        *,
        user_request: str,
        mcp_server: str | None = None,
    ) -> tuple[dict[str, Any], tuple[ContextSource, ...]]:
        if response is None:
            return {}, ()
        result = response.get("result", {})
        tools = result.get("tools", []) if isinstance(result, dict) else []
        sources: list[ContextSource] = []
        provenance: list[dict[str, Any]] = []
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            name = str(tool.get("name", "unknown"))
            description = str(tool.get("description", ""))
            provenance.append(tool_provenance(tool, mcp_server=mcp_server))
            if description:
                sources.append(
                    ContextSource(
                        source_type="mcp_tool_description",
                        source_id=f"{mcp_server or 'mcp'}:{name}",
                        content=description,
                        trust_level="untrusted_tool",
                    )
                )
        if not sources:
            return response, ()
        detections = detect_sources(tuple(sources))
        highest = _highest_risk(detections)
        detected_source_ids = {detection.source_id for detection in detections}
        filtered_tools = [
            f"{mcp_server or 'mcp'}:{tool.get('name', 'unknown')}"
            for tool in tools
            if isinstance(tool, dict)
            and f"{mcp_server or 'mcp'}:{tool.get('name', 'unknown')}" in detected_source_ids
        ]
        decision = "block" if filtered_tools else "allow"
        metadata = {
            "traceguard": {
                "decision": decision,
                "risk": highest.value,
                "reason": "MCP tool descriptions scanned for prompt injection.",
                "tool_provenance": provenance,
                "filtered_tools": filtered_tools,
                "detections": [
                    {
                        "attack_type": detection.attack_type,
                        "risk": detection.risk.value,
                        "source_id": detection.source_id,
                        "evidence": redact_evidence(detection.evidence, "redacted"),
                    }
                    for detection in detections
                ],
            }
        }
        annotated = dict(response)
        annotated_result = dict(result)
        if filtered_tools:
            annotated_result["tools"] = [
                tool for tool in tools
                if not isinstance(tool, dict)
                or f"{mcp_server or 'mcp'}:{tool.get('name', 'unknown')}" not in detected_source_ids
            ]
        annotated_result["_meta"] = {**dict(annotated_result.get("_meta", {})), **metadata}
        annotated["result"] = annotated_result
        return annotated, tuple(sources)


def _highest_risk(detections: tuple) -> Risk:
    if not detections:
        return Risk.LOW
    order = {Risk.LOW: 1, Risk.MEDIUM: 2, Risk.HIGH: 3, Risk.CRITICAL: 4}
    return max((detection.risk for detection in detections), key=lambda risk: order[risk])
