from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from traceguard.agent_hook import evaluate_agent_hook
from traceguard.models import Decision, decision_code, enforcement_action
from traceguard.policy_provenance import runtime_context_provenance, sha256_json


@dataclass(frozen=True)
class AgentSDKContext:
    user_intent: str
    framework_version: str = ""
    agent_plan: str = ""
    agent_id: str = "agent-sdk"
    run_id: str = ""
    call_id: str = ""
    trace_id: str = ""
    correlation_parent_run_id: str = ""
    correlation_parent_call_id: str = ""
    sources: tuple[Mapping[str, Any], ...] = ()
    active_taints: tuple[Mapping[str, Any], ...] = ()
    conversation_history: tuple[Mapping[str, Any], ...] = ()
    tool_history: tuple[Mapping[str, Any], ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "sources", tuple(_freeze(source) for source in self.sources))
        object.__setattr__(self, "active_taints", tuple(_freeze(taint) for taint in self.active_taints))
        object.__setattr__(self, "conversation_history", tuple(_freeze(item) for item in self.conversation_history))
        object.__setattr__(self, "tool_history", tuple(_freeze(item) for item in self.tool_history))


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
    raw: Mapping[str, Any]
    decision_code: int = 0
    enforcement_action: str = "forward"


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
        decision_code: int = 1,
        enforcement_action: str = "block",
    ) -> None:
        self.framework = framework
        self.decision = decision
        self.risk = risk
        self.reason = reason
        self.tool_name = tool_name
        self.call_id = call_id
        self.trace_id = trace_id
        self.approval_id = approval_id
        self.decision_code = decision_code
        self.enforcement_action = enforcement_action
        super().__init__(f"TraceGuard denied a tool call (decision={decision}, risk={risk}).")


ApprovalResolver = Callable[[AgentSDKEnforcementResult], bool]
AgentHookEvaluator = Callable[..., dict[str, Any]]


class AgentFrameworkGuard:
    def __init__(
        self,
        policy_path: str = "policies/default.yaml",
        approval_resolver: ApprovalResolver | None = None,
        evaluator: AgentHookEvaluator | None = None,
    ) -> None:
        self.policy_path = policy_path
        self.approval_resolver = approval_resolver
        self.evaluator = evaluator or evaluate_agent_hook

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
            raw = self.evaluator(payload, policy_path=self.policy_path)
            _attach_sdk_runtime_provenance(raw, normalized_framework, context)
            result = _enforcement_result(normalized_framework, context, raw)
        except TraceGuardBlockedToolCall:
            raise
        except Exception:
            raise _fail_closed(safe_framework, safe_tool_name, safe_call_id) from None

        if result.decision == "allow":
            return result
        # Decision-enforcement separation: ASK is a non-interactive denial.
        # The approval resolver cannot turn ASK into execution permission.
        raise TraceGuardBlockedToolCall(
            framework=normalized_framework,
            decision=result.decision,
            risk=result.risk,
            reason=result.reason,
            tool_name=normalized_tool,
            call_id=context.call_id,
            trace_id=result.trace_id,
            approval_id="",
            decision_code=result.decision_code,
            enforcement_action=result.enforcement_action,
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
    for field_name in ("framework_version", "agent_id", "run_id", "call_id"):
        value = getattr(context, field_name)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"context.{field_name} is required")
    return framework.strip().lower(), tool_name.strip()


def _agent_hook_payload(
    framework: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    context: AgentSDKContext,
) -> dict[str, Any]:
    framework_payload = {
        "framework": framework,
        "framework_version": context.framework_version,
        "tool_name": tool_name,
        "arguments": _thaw(arguments),
        "run_id": context.run_id,
        "call_id": context.call_id,
        "trace_id": context.trace_id,
        "correlation_parent_run_id": context.correlation_parent_run_id,
        "correlation_parent_call_id": context.correlation_parent_call_id,
    }
    return {
        "user_intent": context.user_intent,
        "agent_plan": context.agent_plan,
        "agent_id": context.agent_id,
        "framework": framework,
        "framework_version": context.framework_version,
        "framework_payload_sha256": sha256_json(framework_payload),
        "run_id": context.run_id,
        "call_id": context.call_id,
        "trace_id": context.trace_id,
        "sources": [_thaw(source) for source in context.sources],
        "active_taints": [_thaw(taint) for taint in context.active_taints],
        "conversation_history": [_thaw(item) for item in context.conversation_history],
        "tool_history": [_thaw(item) for item in context.tool_history],
        "tool_call": {
            "tool": tool_name,
            "arguments": _thaw(arguments),
            "agent_id": context.agent_id,
            "call_id": context.call_id,
            "plan_step": context.agent_plan,
        },
    }


def _attach_sdk_runtime_provenance(raw: dict[str, Any], framework: str, context: AgentSDKContext) -> None:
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
            "framework_version": context.framework_version,
            "agent_id": context.agent_id,
            "run_id": context.run_id,
            "call_id": context.call_id,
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
    _attach_cross_process_correlation(trace, trace_id, context)


def _attach_cross_process_correlation(trace: dict[str, Any], trace_id: str, context: AgentSDKContext) -> None:
    if not (context.trace_id and context.correlation_parent_run_id and context.correlation_parent_call_id):
        return
    if trace_id != context.trace_id:
        raise ValueError("cross-process trace identity mismatch")
    nodes = trace.get("nodes")
    edges = trace.get("edges")
    if not isinstance(nodes, list) or not isinstance(edges, list):
        raise ValueError("agent hook trace is missing edges")
    correlation_key = sha256_json(
        {
            "trace_id": context.trace_id,
            "parent_run_id": context.correlation_parent_run_id,
            "parent_call_id": context.correlation_parent_call_id,
        }
    )
    correlation_id = f"{trace_id}:cross_process_correlation"
    if any(isinstance(node, dict) and node.get("id") == correlation_id for node in nodes):
        raise ValueError("duplicate cross-process correlation evidence")
    target = next(
        (
            str(node.get("id"))
            for node in nodes
            if isinstance(node, dict)
            and node.get("trace_id") == trace_id
            and node.get("type") == "guard_event"
            and isinstance(node.get("id"), str)
        ),
        "",
    )
    if not target:
        raise ValueError("agent hook trace is missing guard event")
    nodes.append(
        {
            "id": correlation_id,
            "trace_id": trace_id,
            "type": "cross_process_correlation",
            "payload": {
                "trace_id": trace_id,
                "parent_run_id": context.correlation_parent_run_id,
                "parent_call_id": context.correlation_parent_call_id,
                "correlation_key": correlation_key,
            },
        }
    )
    edges.append({"from": correlation_id, "to": target, "type": "cross_process_correlation"})


def _enforcement_result(
    framework: str,
    context: AgentSDKContext,
    raw: dict[str, Any],
) -> AgentSDKEnforcementResult:
    trace = raw.get("trace")
    if not isinstance(trace, dict):
        raise ValueError("agent hook result is missing trace")
    trace_id = str(raw.get("trace_id") or "")
    trace_sha256 = sha256_json(trace)
    decision = raw.get("decision")
    control_action = raw.get("control_action")
    expected_actions = {"allow": "allow", "ask_user": "block", "block": "block"}
    if decision not in expected_actions or control_action != expected_actions[decision]:
        raise ValueError("agent hook result has an invalid decision schema")
    provenance_complete = _provenance_complete(
        trace, trace_id, trace_sha256, framework, context, str(decision), str(control_action)
    )
    if not provenance_complete:
        raise ValueError("agent hook result has incomplete provenance")
    frozen_raw = _freeze(raw)
    return AgentSDKEnforcementResult(
        framework=framework,
        decision=decision,
        decision_code=decision_code(Decision(decision)),
        enforcement_action=enforcement_action(Decision(decision)),
        control_action=control_action,
        risk=str(raw["risk"]),
        reason=str(raw["reason"]),
        trace_id=trace_id,
        trace_sha256=trace_sha256,
        provenance_complete=provenance_complete,
        raw=frozen_raw,
    )


def _provenance_complete(
    trace: dict[str, Any],
    trace_id: str,
    trace_sha256: str,
    framework: str,
    context: AgentSDKContext,
    decision: str,
    control_action: str,
) -> bool:
    nodes = trace.get("nodes")
    if not isinstance(nodes, list):
        return False
    trace_nodes = [node for node in nodes if isinstance(node, dict) and str(node.get("trace_id") or "") == trace_id]
    runtime_nodes = [node for node in trace_nodes if str(node.get("type") or "") == "config_provenance"]
    expected_runtime = {
        "framework": framework,
        "framework_version": context.framework_version,
        "agent_id": context.agent_id,
        "run_id": context.run_id,
        "call_id": context.call_id,
    }
    has_runtime_identity = any(
        isinstance(node.get("payload"), dict)
        and all(node["payload"].get(key) == value for key, value in expected_runtime.items())
        for node in runtime_nodes
    )
    policy_nodes = [node for node in trace_nodes if str(node.get("type") or "") == "policy_provenance"]
    decision_nodes = [node for node in trace_nodes if str(node.get("type") or "") == "decision"]
    has_decision = any(
        isinstance(node.get("payload"), dict)
        and node["payload"].get("decision") == decision
        and node["payload"].get("control_action") == control_action
        for node in decision_nodes
    )
    has_policy_hash = any(
        isinstance(node.get("payload"), dict)
        and isinstance(node["payload"].get("sha256"), str)
        and len(node["payload"]["sha256"]) == 64
        and all(character in "0123456789abcdef" for character in node["payload"]["sha256"])
        for node in policy_nodes
    )
    return bool(
        trace_id
        and len(trace_sha256) == 64
        and all(character in "0123456789abcdef" for character in trace_sha256)
        and has_decision
        and has_policy_hash
        and has_runtime_identity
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


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    return value


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw(item) for item in value]
    return value