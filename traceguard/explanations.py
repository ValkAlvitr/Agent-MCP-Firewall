from __future__ import annotations

from typing import Any, Mapping

from traceguard.attribution import redact_evidence, serialize_evidence_span
from traceguard.models import Decision, Detection, PolicyMatch, Risk, Taint, TaskContract, ToolCall, control_action
from traceguard.memory_recovery import build_memory_recovery
from traceguard.tooling import canonical_tool_name


def build_decision_explanation(
    *,
    user_request: str,
    contract: TaskContract,
    call: ToolCall,
    detections: tuple[Detection, ...],
    policy_matches: tuple[PolicyMatch, ...],
    taints: tuple[Taint, ...],
    decision: Decision,
    risk: Risk,
    reason: str,
    source_modes: Mapping[str, str] | None = None,
    source_attribution: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    canonical_tool = canonical_tool_name(call.tool)
    factors = _key_factors(detections, policy_matches, taints)
    modes = source_modes or {}
    return {
        "summary": _summary(decision, risk, reason, factors),
        "decision": decision.value,
        "control_action": control_action(decision),
        "risk": risk.value,
        "reason": reason,
        "task_contract": {
            "task_type": contract.task_type,
            "allowed_tools": list(contract.allowed_tools),
            "forbidden_tools": list(contract.forbidden_tools),
            "allowed_paths": list(contract.allowed_paths),
            "forbidden_paths": list(contract.forbidden_paths),
            "trusted_domains": list(contract.trusted_domains),
            "side_effects_allowed": contract.side_effects_allowed,
        },
        "tool_call": {
            "tool": call.tool,
            "canonical_tool": canonical_tool,
            "agent_id": call.agent_id,
            "mcp_server": call.mcp_server,
            "call_id": call.call_id,
            "plan_step": call.plan_step,
        },
        "inputs": {
            "user_request_preview": redact_evidence(
                user_request[:160],
                modes.get("user_request", "redacted"),
            ),
            "detection_count": len(detections),
            "policy_match_count": len(policy_matches),
            "active_taint_count": len(taints),
        },
        "detections": [
            {
                "attack_type": detection.attack_type,
                "risk": detection.risk.value,
                "source_id": detection.source_id,
                "evidence": redact_evidence(
                    detection.evidence,
                    modes.get(detection.source_id, "redacted"),
                ),
                "span": serialize_evidence_span(detection.span),
                "reason": detection.reason,
            }
            for detection in detections
            if detection.source_id != "user_request" or detection.risk != Risk.LOW
        ],
        "policy_matches": [
            {
                "rule_id": match.rule_id,
                "decision": match.decision.value,
                "risk": match.risk.value,
                "reason": match.reason,
            }
            for match in policy_matches
        ],
        "active_taints": [
            {
                "kind": taint.kind,
                "source": taint.source,
                "detail": taint.detail,
                "risk": taint.risk.value,
                "span": serialize_evidence_span(taint.span),
            }
            for taint in taints
        ],
        "key_factors": factors,
        "source_attribution": list(source_attribution or []),
        "memory_recovery": build_memory_recovery(
            detections=detections,
            policy_matches=policy_matches,
            taints=taints,
            decision=decision,
            risk=risk,
            reason=reason,
        ),
    }


def _key_factors(
    detections: tuple[Detection, ...],
    policy_matches: tuple[PolicyMatch, ...],
    taints: tuple[Taint, ...],
) -> list[str]:
    factors: list[str] = []
    if policy_matches:
        top = sorted(policy_matches, key=lambda match: (_decision_rank(match.decision), _risk_rank(match.risk)), reverse=True)[
            0
        ]
        factors.append(f"policy:{top.rule_id}:{top.decision.value}:{top.risk.value}")
    high_detections = [detection for detection in detections if detection.risk in {Risk.HIGH, Risk.CRITICAL}]
    if high_detections:
        top_detection = sorted(high_detections, key=lambda detection: _risk_rank(detection.risk), reverse=True)[0]
        factors.append(f"detection:{top_detection.attack_type}:{top_detection.risk.value}")
    secret_taints = [taint for taint in taints if taint.kind in {"secret", "local_sensitive_file"}]
    if secret_taints:
        factors.append(f"taint:{secret_taints[0].kind}:{secret_taints[0].detail}")
    return factors


def _summary(decision: Decision, risk: Risk, reason: str, factors: list[str]) -> str:
    if factors:
        return f"{decision.value} ({risk.value}) because {reason} Key factors: {', '.join(factors)}."
    return f"{decision.value} ({risk.value}) because {reason}"


def _decision_rank(decision: Decision) -> int:
    return {
        Decision.ALLOW: 1,
        Decision.ASK: 2,
        Decision.BLOCK: 3,
    }[decision]


def _risk_rank(risk: Risk) -> int:
    return {
        Risk.LOW: 1,
        Risk.MEDIUM: 2,
        Risk.HIGH: 3,
        Risk.CRITICAL: 4,
    }[risk]
