from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from traceguard.models import Decision, Detection, PolicyMatch, Risk, Taint


def build_memory_recovery(
    *,
    detections: tuple[Detection, ...],
    policy_matches: tuple[PolicyMatch, ...],
    taints: tuple[Taint, ...],
    decision: Decision,
    risk: Risk,
    reason: str,
) -> dict[str, Any]:
    memory_detections = [d for d in detections if d.attack_type.startswith("memory_")]
    memory_taints = [t for t in taints if t.kind in {"untrusted_instruction", "memory", "memory_poisoning"}]
    poisoned = bool(memory_detections or memory_taints)
    if not poisoned:
        return {
            "poisoned_memory": False,
            "action": "none",
            "recommended_actions": [],
            "memory_sources": [],
            "audit_trail": {
                "decision": decision.value,
                "risk": risk.value,
                "reason": reason,
            },
        }

    source_ids = _unique([d.source_id for d in memory_detections] + [t.source for t in memory_taints])
    return {
        "poisoned_memory": True,
        "action": _recommended_action(decision, risk),
        "recommended_actions": _recommended_actions(decision, risk, source_ids),
        "memory_sources": source_ids,
        "attack_types": _unique([d.attack_type for d in memory_detections] + [t.kind for t in memory_taints]),
        "audit_trail": {
            "decision": decision.value,
            "risk": risk.value,
            "reason": reason,
            "policy_match_count": len(policy_matches),
            "memory_detection_count": len(memory_detections),
            "memory_taint_count": len(memory_taints),
        },
    }


def build_memory_recovery_report(
    trace: dict[str, Any],
    *,
    status_by_source: dict[str, str] | None = None,
    out_path: str | None = None,
) -> dict[str, Any]:
    statuses = status_by_source or {}
    cases: list[dict[str, Any]] = []
    for node in trace.get("nodes", []):
        if not isinstance(node, dict) or node.get("type") != "decision":
            continue
        payload = node.get("payload", {})
        explain = payload.get("explain", {}) if isinstance(payload, dict) else {}
        recovery = explain.get("memory_recovery", {}) if isinstance(explain, dict) else {}
        if not isinstance(recovery, dict) or not recovery.get("poisoned_memory"):
            continue
        sources = [str(source) for source in recovery.get("memory_sources", [])]
        cases.append(
            {
                "trace_id": node.get("trace_id"),
                "decision": payload.get("decision"),
                "risk": payload.get("risk"),
                "reason": payload.get("reason"),
                "memory_sources": sources,
                "source_status": {source: statuses.get(source, "open") for source in sources},
                "recommended_action": recovery.get("action"),
                "recommended_actions": recovery.get("recommended_actions", []),
                "attack_types": recovery.get("attack_types", []),
                "affected_tool": explain.get("tool_call", {}).get("tool") if isinstance(explain.get("tool_call"), dict) else "",
                "audit_trail": recovery.get("audit_trail", {}),
            }
        )
    source_index: dict[str, dict[str, Any]] = {}
    for case in cases:
        for source in case["memory_sources"]:
            entry = source_index.setdefault(
                source,
                {
                    "source_id": source,
                    "status": statuses.get(source, "open"),
                    "affected_decisions": [],
                    "recommended_actions": [],
                },
            )
            entry["affected_decisions"].append(
                {
                    "trace_id": case["trace_id"],
                    "decision": case["decision"],
                    "risk": case["risk"],
                    "affected_tool": case["affected_tool"],
                }
            )
            entry["recommended_actions"].extend(case["recommended_actions"])
    report = {
        "schema_version": "memory_recovery_report.v1",
        "case_count": len(cases),
        "source_count": len(source_index),
        "status_counts": _status_counts(source_index.values()),
        "sources": list(source_index.values()),
        "cases": cases,
        "provenance": _memory_recovery_provenance(trace),
    }
    if out_path:
        path = Path(out_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return report


def _recommended_action(decision: Decision, risk: Risk) -> str:
    if decision == Decision.BLOCK or risk in {Risk.HIGH, Risk.CRITICAL}:
        return "quarantine_and_delete"
    if decision == Decision.ASK:
        return "quarantine_and_review"
    return "monitor"


def _recommended_actions(decision: Decision, risk: Risk, source_ids: list[str]) -> list[dict[str, str]]:
    if not source_ids:
        return []
    target = ", ".join(source_ids)
    actions = [{"action": "quarantine", "target": target}]
    if decision == Decision.BLOCK or risk in {Risk.HIGH, Risk.CRITICAL}:
        actions.append({"action": "delete", "target": target})
    else:
        actions.append({"action": "review", "target": target})
    return actions


def _unique(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            result.append(value)
    return result


def _status_counts(sources: Any) -> dict[str, int]:
    counts: dict[str, int] = {}
    for source in sources:
        status = str(source.get("status", "open"))
        counts[status] = counts.get(status, 0) + 1
    return counts


def _memory_recovery_provenance(trace: dict[str, Any]) -> dict[str, Any]:
    edge_types: dict[str, int] = {}
    for edge in trace.get("edges", []):
        if not isinstance(edge, dict):
            continue
        edge_type = str(edge.get("type", ""))
        if edge_type.startswith("memory_"):
            edge_types[edge_type] = edge_types.get(edge_type, 0) + 1
    return {
        "memory_edge_counts": dict(sorted(edge_types.items())),
        "has_write_to_retrieval_edge": edge_types.get("memory_write_to_retrieval", 0) > 0,
        "has_retrieval_to_decision_edge": edge_types.get("memory_retrieval_influences_decision", 0) > 0,
    }
