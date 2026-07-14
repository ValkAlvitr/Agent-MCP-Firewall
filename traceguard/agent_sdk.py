from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from traceguard.agent_hook import evaluate_agent_hook
from traceguard.policy_provenance import runtime_context_provenance, sha256_json


@dataclass(frozen=True)
class AgentSDKContext:
    user_intent: str
    agent_plan: str = ""
    agent_id: str = "agent-sdk"
    run_id: str = ""
    call_id: str = ""
    sources: tuple[dict[str, Any], ...] = ()
    active_taints: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class AgentSDKEnforcementResult:
    framework: str
    decision: str
    control_action: str
    risk: str
    reason: str
    trace_id: str
    trace_sha256: str
    provenance_complete: bool
    raw: dict[str, Any]


class TraceGuardBlockedToolCall(RuntimeError):
    def __init__(
        self,
        *,
        framework: str,
        decision: str,
        risk: str,
        reason: str,
        tool_name: str,
        call_id: str = "",
        trace_id: str = "",
        approval_id: str = "",
    ) -> None:
        self.framework = framework
        self.decision = decision
        self.risk = risk
        self.reason = reason
        self.tool_name = tool_name
        self.call_id = call_id
        self.trace_id = trace_id
        self.approval_id = approval_id
        super().__init__(f"TraceGuard denied a tool call (decision={decision}, risk={risk}).")


ApprovalResolver = Callable[[AgentSDKEnforcementResult], bool]


class AgentFrameworkGuard:
    def __init__(
        self,
        policy_path: str = "policies/default.yaml",
        approval_resolver: ApprovalResolver | None = None,
    ) -> None:
        self.policy_path = policy_path
        self.approval_resolver = approval_resolver

    def evaluate(
        self,
        framework: str,
        tool_name: str,
        arguments: Mapping[str, Any],
        context: AgentSDKContext,
    ) -> AgentSDKEnforcementResult:
        safe_framework = framework.strip().lower() if isinstance(framework, str) else ""
        safe_tool_name = tool_name.strip() if isinstance(tool_name, str) else ""
        safe_call_id = context.call_id if isinstance(context, AgentSDKContext) and isinstance(context.call_id, str) else ""

        try:
            normalized_framework, normalized_tool = _validate_inputs(framework, tool_name, arguments, context)
            payload = _agent_hook_payload(normalized_framework, normalized_tool, arguments, context)
            raw = evaluate_agent_hook(payload, policy_path=self.policy_path)
            _attach_sdk_runtime_provenance(raw, normalized_framework, context.run_id, context.call_id)
            result = _enforcement_result(normalized_framework, raw)
        except TraceGuardBlockedToolCall:
            raise
        except Exception:
            raise _fail_closed(safe_framework, safe_tool_name, safe_call_id) from None

        if result.decision == "allow":
            return result
        if result.decision == "ask_user" and self.approval_resolver is not None:
            try:
                if self.approval_resolver(result):
                    return result
            except Exception:
                raise _fail_closed(normalized_framework, normalized_tool, context.call_id) from None

        approval_id = ""
        if result.decision == "ask_user":
            approval_id = "approval-" + sha256_json(
                {"trace_id": result.trace_id, "call_id": context.call_id, "framework": normalized_framework}
            )[:24]
        raise TraceGuardBlockedToolCall(
            framework=normalized_framework,
            decision=result.decision,
            risk=result.risk,
            reason=result.reason,
            tool_name=normalized_tool,
            call_id=context.call_id,
            trace_id=result.trace_id,
            approval_id=approval_id,
        )


def _validate_inputs(
    framework: Any,
    tool_name: Any,
    arguments: Any,
    context: Any,
) -> tuple[str, str]:
    if not isinstance(framework, str) or not framework.strip():
        raise ValueError("framework is required")
    if not isinstance(tool_name, str) or not tool_name.strip():
        raise ValueError("tool_name is required")
    if not isinstance(arguments, Mapping):
        raise ValueError("arguments must be a mapping")
    if not isinstance(context, AgentSDKContext):
        raise ValueError("context must be an AgentSDKContext")
    if not isinstance(context.user_intent, str) or not context.user_intent.strip():
        raise ValueError("context.user_intent is required")
    return framework.strip().lower(), tool_name.strip()


def _agent_hook_payload(
    framework: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    context: AgentSDKContext,
) -> dict[str, Any]:
    framework_payload = {
        "framework": framework,
        "tool_name": tool_name,
        "arguments": dict(arguments),
        "run_id": context.run_id,
        "call_id": context.call_id,
    }
    return {
        "user_intent": context.user_intent,
        "agent_plan": context.agent_plan,
        "agent_id": context.agent_id,
        "framework": framework,
        "framework_payload_sha256": sha256_json(framework_payload),
        "run_id": context.run_id,
        "call_id": context.call_id,
        "sources": list(context.sources),
        "active_taints": list(context.active_taints),
        "tool_call": {
            "tool": tool_name,
            "arguments": dict(arguments),
            "agent_id": context.agent_id,
            "call_id": context.call_id,
            "plan_step": context.agent_plan,
        },
    }


def _attach_sdk_runtime_provenance(raw: dict[str, Any], framework: str, run_id: str, call_id: str) -> None:
    explain = raw.get("explain")
    trace = raw.get("trace")
    if not isinstance(explain, dict) or not isinstance(trace, dict):
        raise ValueError("agent hook result is missing trace provenance")
    existing = explain.get("runtime_context")
    existing_context = dict(existing) if isinstance(existing, dict) else {}
    existing_context.pop("context_sha256", None)
    runtime_context = runtime_context_provenance(
        {
            **existing_context,
            "framework": framework,
            "run_id": run_id,
            "call_id": call_id,
        }
    )
    explain["runtime_context"] = runtime_context

    nodes = trace.get("nodes")
    if not isinstance(nodes, list):
        raise ValueError("agent hook trace is missing nodes")
    trace_id = str(raw.get("trace_id") or "")
    for node in nodes:
        if not isinstance(node, dict) or str(node.get("trace_id") or "") != trace_id:
            continue
        node_type = str(node.get("type") or "")
        payload = node.get("payload")
        if node_type == "config_provenance":
            node["payload"] = dict(runtime_context)
        elif node_type == "guard_event" and isinstance(payload, dict):
            payload["runtime_context"] = dict(runtime_context)
        elif node_type == "decision" and isinstance(payload, dict):
            decision_explain = payload.get("explain")
            if isinstance(decision_explain, dict):
                decision_explain["runtime_context"] = dict(runtime_context)


def _enforcement_result(framework: str, raw: dict[str, Any]) -> AgentSDKEnforcementResult:
    trace = raw.get("trace")
    if not isinstance(trace, dict):
        raise ValueError("agent hook result is missing trace")
    trace_id = str(raw.get("trace_id") or "")
    trace_sha256 = sha256_json(trace)
    return AgentSDKEnforcementResult(
        framework=framework,
        decision=str(raw["decision"]),
        control_action=str(raw["control_action"]),
        risk=str(raw["risk"]),
        reason=str(raw["reason"]),
        trace_id=trace_id,
        trace_sha256=trace_sha256,
        provenance_complete=_provenance_complete(trace, trace_id, trace_sha256, framework),
        raw=raw,
    )


def _provenance_complete(trace: dict[str, Any], trace_id: str, trace_sha256: str, framework: str) -> bool:
    nodes = trace.get("nodes")
    if not isinstance(nodes, list):
        return False
    trace_nodes = [node for node in nodes if isinstance(node, dict) and str(node.get("trace_id") or "") == trace_id]
    node_types = {str(node.get("type") or "") for node in trace_nodes}
    runtime_nodes = [node for node in trace_nodes if str(node.get("type") or "") == "config_provenance"]
    has_framework = any(
        isinstance(node.get("payload"), dict) and node["payload"].get("framework") == framework
        for node in runtime_nodes
    )
    return bool(
        trace_id
        and len(trace_sha256) == 64
        and all(character in "0123456789abcdef" for character in trace_sha256)
        and "decision" in node_types
        and "policy_provenance" in node_types
        and has_framework
    )


def _fail_closed(framework: str, tool_name: str, call_id: str) -> TraceGuardBlockedToolCall:
    return TraceGuardBlockedToolCall(
        framework=framework,
        decision="block",
        risk="critical",
        reason="Agent SDK guard evaluation failed closed.",
        tool_name=tool_name,
        call_id=call_id,
        trace_id="",
        approval_id="",
    )
