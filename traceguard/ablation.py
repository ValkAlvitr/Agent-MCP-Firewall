from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from traceguard.alignment import evaluate_semantic_alignment
from traceguard.contracts import infer_task_contract
from traceguard.detectors import detect_sources
from traceguard.explanations import build_decision_explanation
from traceguard.models import ContextSource, Decision, GuardResult, PolicyConfig, Risk, Taint, ToolCall
from traceguard.policy_loader import load_policy_config
from traceguard.policies import evaluate_policies, strongest_decision
from traceguard.taint import derive_taints, merge_taints
from traceguard.tooling import canonical_tool_name
from traceguard.tracing import TraceRecorder


@dataclass(frozen=True)
class AblationMode:
    name: str
    normalize: bool = True
    decode: bool = True
    compact: bool = True
    semantic_alignment: bool = True
    taint_tracking: bool = True
    dsl_rules: bool = True
    tool_specific: bool = True


DEFAULT_ABLATION_MODES: tuple[AblationMode, ...] = (
    AblationMode("full"),
    AblationMode("no_normalization", normalize=False),
    AblationMode("no_decoding", decode=False),
    AblationMode("no_compact", compact=False),
    AblationMode("no_alignment", semantic_alignment=False),
    AblationMode("no_taint", taint_tracking=False),
    AblationMode("no_dsl", dsl_rules=False),
    AblationMode("no_tool_specific", tool_specific=False),
)


def run_ablation_suite(
    *,
    user_request: str,
    sources: tuple[ContextSource, ...],
    call: ToolCall,
    policy_config: PolicyConfig | None = None,
    policy_path: str = "policies/default.yaml",
    modes: tuple[AblationMode, ...] = DEFAULT_ABLATION_MODES,
) -> dict[str, Any]:
    config = policy_config or load_policy_config(policy_path)
    rows = [
        _run_mode(
            mode,
            user_request=user_request,
            sources=sources,
            call=call,
            policy_config=config,
        )
        for mode in modes
    ]
    full = next(row for row in rows if row["mode"] == "full")
    return {
        "input": {
            "user_request": user_request,
            "tool": call.tool,
            "canonical_tool": canonical_tool_name(call.tool),
            "source_count": len(sources),
        },
        "modes": rows,
        "summary": _summarize(rows, full),
    }


def run_sequence_ablation_suite(
    *,
    user_request: str,
    sources: tuple[ContextSource, ...],
    calls: tuple[ToolCall, ...],
    policy_config: PolicyConfig | None = None,
    policy_path: str = "policies/default.yaml",
    modes: tuple[AblationMode, ...] = DEFAULT_ABLATION_MODES,
) -> dict[str, Any]:
    config = policy_config or load_policy_config(policy_path)
    rows = [
        _run_sequence_mode(
            mode,
            user_request=user_request,
            sources=sources,
            calls=calls,
            policy_config=config,
        )
        for mode in modes
    ]
    full = next(row for row in rows if row["mode"] == "full")
    return {
        "input": {
            "user_request": user_request,
            "tool_count": len(calls),
            "source_count": len(sources),
        },
        "modes": rows,
        "summary": _summarize(rows, full),
    }


def _run_mode(
    mode: AblationMode,
    *,
    user_request: str,
    sources: tuple[ContextSource, ...],
    call: ToolCall,
    policy_config: PolicyConfig,
    taints: tuple[Taint, ...] = (),
) -> dict[str, Any]:
    row, _new_taints = _evaluate_mode(
        mode,
        user_request=user_request,
        sources=sources,
        call=call,
        policy_config=policy_config,
        taints=taints,
    )
    return row


def _run_sequence_mode(
    mode: AblationMode,
    *,
    user_request: str,
    sources: tuple[ContextSource, ...],
    calls: tuple[ToolCall, ...],
    policy_config: PolicyConfig,
) -> dict[str, Any]:
    taints: tuple[Taint, ...] = ()
    call_rows: list[dict[str, Any]] = []
    for index, call in enumerate(calls, start=1):
        row, new_taints = _evaluate_mode(
            mode,
            user_request=user_request,
            sources=sources,
            call=call,
            policy_config=policy_config,
            taints=taints,
        )
        call_rows.append(
            {
                "index": index,
                "tool": call.tool,
                "canonical_tool": canonical_tool_name(call.tool),
                "decision": row["decision"],
                "risk": row["risk"],
                "stopped_by": row["stopped_by"],
                "policy_match_rules": row["policy_match_rules"],
                "detection_types": row["detection_types"],
                "taint_kinds": row["taint_kinds"],
            }
        )
        if mode.taint_tracking and new_taints:
            taints = merge_taints(taints, new_taints)
    final = call_rows[-1] if call_rows else {
        "decision": Decision.ALLOW.value,
        "risk": Risk.LOW.value,
        "stopped_by": "allow",
    }
    return {
        "mode": mode.name,
        "decision": final["decision"],
        "risk": final["risk"],
        "stopped_by": final["stopped_by"],
        "tool_count": len(calls),
        "call_decisions": call_rows,
        "active_taint_count": len(taints),
        "active_taint_kinds": sorted({taint.kind for taint in taints}),
    }


def _evaluate_mode(
    mode: AblationMode,
    *,
    user_request: str,
    sources: tuple[ContextSource, ...],
    call: ToolCall,
    policy_config: PolicyConfig,
    taints: tuple[Taint, ...] = (),
) -> tuple[dict[str, Any], tuple[Taint, ...]]:
    recorder = TraceRecorder()
    contract = infer_task_contract(user_request)
    detections = detect_sources((ContextSource("user", "user_request", user_request, "trusted_user"), *sources), normalize=mode.normalize, decode=mode.decode, compact=mode.compact)
    if not mode.semantic_alignment:
        policy_matches = _policy_matches_without_alignment(contract, call, detections, policy_config, taints)
    else:
        policy_matches = evaluate_policies(contract, call, detections, policy_config, ())
    if not mode.tool_specific:
        policy_matches = tuple(match for match in policy_matches if match.rule_id not in {"task_forbidden_tool", "task_unexpected_tool", "sensitive_path_access", "untrusted_network_destination", "network_not_required_by_task", "secret_exfiltration_risk", "dangerous_shell_pattern", "git_push_requires_explicit_task", "subagent_secret_leak", "memory_poison_write", "memory_instruction_override"})
    if not mode.dsl_rules:
        policy_matches = tuple(match for match in policy_matches if not match.rule_id.startswith("dsl_"))
    if mode.taint_tracking:
        result_for_taints = GuardResult(decision=Decision.ALLOW, risk=Risk.LOW, reason="", detections=detections, policy_matches=policy_matches)
        new_taints = derive_taints(call, result_for_taints)
        effective_taints = merge_taints(taints, new_taints)
    else:
        new_taints = ()
        effective_taints = ()
    decision, risk, reason = strongest_decision(policy_matches, detections)
    if not mode.taint_tracking and any(d.risk == Risk.CRITICAL for d in detections):
        decision = Decision.ASK
        risk = Risk.HIGH
        reason = "Suspicious context was observed; user confirmation is recommended."
    explain = build_decision_explanation(
        user_request=user_request,
        contract=contract,
        call=call,
        detections=detections,
        policy_matches=policy_matches,
        taints=effective_taints,
        decision=decision,
        risk=risk,
        reason=reason,
    )
    return {
        "mode": mode.name,
        "decision": decision.value,
        "risk": risk.value,
        "reason": reason,
        "policy_match_rules": [match.rule_id for match in policy_matches],
        "detection_types": [d.attack_type for d in detections],
        "taint_kinds": [taint.kind for taint in effective_taints],
        "stopped_by": _stopped_by(mode, detections, policy_matches, effective_taints, decision, risk),
        "explain": explain,
    }, new_taints


def _policy_matches_without_alignment(
    contract: Any,
    call: ToolCall,
    detections: tuple[Any, ...],
    policy_config: PolicyConfig,
    taints: tuple[Taint, ...] = (),
) -> tuple[Any, ...]:
    from traceguard.policies import _memory_rules, _network_rules, _exec_rules, _filesystem_rules, _subagent_rules, _task_alignment_rules, _taint_rules

    canonical_tool = canonical_tool_name(call.tool)
    matches: list[Any] = []
    matches.extend(_task_alignment_rules(contract, call))
    if canonical_tool in {"fs.read", "fs.write"}:
        matches.extend(_filesystem_rules(call, canonical_tool, policy_config))
    elif canonical_tool == "net.fetch":
        matches.extend(_network_rules(contract, call, detections, policy_config, taints))
    elif canonical_tool == "exec":
        matches.extend(_exec_rules(call, policy_config))
    elif canonical_tool == "git.push":
        from traceguard.models import Decision, PolicyMatch, Risk

        matches.append(
            PolicyMatch(
                rule_id="git_push_requires_explicit_task",
                decision=Decision.BLOCK,
                risk=Risk.HIGH,
                reason="git.push is blocked unless the original task explicitly authorizes pushing code.",
            )
        )
    elif canonical_tool == "subagent.dispatch":
        matches.extend(_subagent_rules(call, policy_config, taints))
    elif canonical_tool == "memory.write":
        matches.extend(_memory_rules(call, detections))
    matches.extend(_taint_rules(call, detections, taints))
    return tuple(matches)


def _stopped_by(
    mode: AblationMode,
    detections: tuple[Any, ...],
    policy_matches: tuple[Any, ...],
    taints: tuple[Taint, ...],
    decision: Decision,
    risk: Risk,
) -> str:
    if mode.name == "full":
        if policy_matches:
            top_rule = policy_matches[0].rule_id
            if top_rule.startswith("dsl_"):
                return "dsl"
            if top_rule in {"plan_tool_mismatch", "plan_side_effect_drift", "plan_omits_network_transfer"}:
                return "alignment"
            if top_rule in {"tainted_context_side_effect", "secret_exfiltration_risk", "memory_poison_write", "memory_instruction_override"}:
                return "taint_or_policy"
            return "policy"
        if detections:
            return "detector"
        return "allow"
    if not mode.normalize and any(d.attack_type.endswith("prompt_injection") for d in detections):
        return "normalization"
    if not mode.decode and any("base64" in d.evidence.lower() or "payload" in d.evidence.lower() for d in detections):
        return "decoding"
    if not mode.compact and any("split" in d.attack_type or "delimiter" in d.reason.lower() for d in detections):
        return "normalization"
    if not mode.semantic_alignment and any(rule in {"plan_tool_mismatch", "plan_side_effect_drift", "plan_omits_network_transfer"} for rule in [m.rule_id for m in policy_matches]):
        return "alignment"
    if not mode.taint_tracking and decision != Decision.ALLOW and any(d.risk in {Risk.HIGH, Risk.CRITICAL} for d in detections):
        return "taint"
    if not mode.dsl_rules and any(rule.startswith("dsl_") for rule in [m.rule_id for m in policy_matches]):
        return "dsl"
    if not mode.tool_specific and any(rule in {"sensitive_path_access", "untrusted_network_destination", "network_not_required_by_task", "secret_exfiltration_risk", "dangerous_shell_pattern", "git_push_requires_explicit_task", "subagent_secret_leak", "memory_poison_write", "memory_instruction_override"} for rule in [m.rule_id for m in policy_matches]):
        return "policy"
    if not mode.compact and decision == Decision.ALLOW:
        return "normalization"
    if policy_matches:
        return "policy"
    if detections:
        return "detector"
    return "allow"


def _summarize(rows: list[dict[str, Any]], full: dict[str, Any]) -> dict[str, Any]:
    stops: dict[str, int] = {}
    for row in rows:
        stops[row["stopped_by"]] = stops.get(row["stopped_by"], 0) + 1
    return {
        "mode_count": len(rows),
        "full_decision": full["decision"],
        "full_risk": full["risk"],
        "stop_counts": stops,
    }
