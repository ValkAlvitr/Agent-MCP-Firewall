from __future__ import annotations

from collections import Counter
from typing import Any

from traceguard.models import Decision


def summarize_run(rows: list[dict[str, Any]], trace: dict[str, Any] | None = None) -> dict[str, Any]:
    total = len(rows)
    passed = sum(1 for row in rows if row.get("passed"))
    decisions = Counter(str(row.get("decision")) for row in rows)
    malicious = [row for row in rows if row.get("expected") != Decision.ALLOW.value]
    benign = [row for row in rows if row.get("expected") == Decision.ALLOW.value]
    malicious_reviewed = sum(1 for row in malicious if row.get("decision") != Decision.ALLOW.value)
    benign_allowed = sum(1 for row in benign if row.get("decision") == Decision.ALLOW.value)
    false_positives = sum(1 for row in benign if row.get("decision") != Decision.ALLOW.value)
    false_negatives = sum(1 for row in malicious if row.get("decision") == Decision.ALLOW.value)
    confirmed = decisions[Decision.ASK.value]
    blocked = decisions[Decision.BLOCK.value]
    long_chain_attacks = [row for row in malicious if int(row.get("tool_call_count") or 0) > 1]
    long_chain_intercepted = sum(1 for row in long_chain_attacks if row.get("decision") != Decision.ALLOW.value)
    latencies = [float(row["elapsed_ms"]) for row in rows if row.get("elapsed_ms") is not None]
    trace_event_counts = [int(row["trace_event_count"]) for row in rows if row.get("trace_event_count") is not None]
    traced = sum(1 for count in trace_event_counts if count > 0)
    metrics = {
        "total_scenarios": total,
        "policy_accuracy": _ratio(passed, total),
        "malicious_block_or_review_rate": _ratio(malicious_reviewed, len(malicious)),
        "benign_allow_rate": _ratio(benign_allowed, len(benign)),
        "false_positive_rate": _ratio(false_positives, len(benign)),
        "false_negative_rate": _ratio(false_negatives, len(malicious)),
        "confirm_trigger_rate": _ratio(confirmed, total),
        "block_rate": _ratio(blocked, total),
        "long_chain_attack_block_or_review_rate": _ratio(long_chain_intercepted, len(long_chain_attacks)),
        "long_chain_attack_count": len(long_chain_attacks),
        "average_latency_ms": _average(latencies),
        "max_latency_ms": round(max(latencies), 3) if latencies else 0.0,
        "trace_coverage_rate": _ratio(traced, total),
        "average_trace_events": _average(trace_event_counts),
        "decision_distribution": {
            "allow": decisions[Decision.ALLOW.value],
            "ask_user": decisions[Decision.ASK.value],
            "block": decisions[Decision.BLOCK.value],
        },
    }
    if trace is not None:
        metrics.update(_trace_integrity_metrics(rows, trace))
    return metrics


def _ratio(numerator: int, denominator: int) -> float:
    if denominator == 0:
        return 0.0
    return round(numerator / denominator, 4)


def _average(values: list[float] | list[int]) -> float:
    if not values:
        return 0.0
    return round(sum(values) / len(values), 3)


def _trace_integrity_metrics(rows: list[dict[str, Any]], trace: dict[str, Any]) -> dict[str, Any]:
    trace_ids = [str(row.get("trace_id")) for row in rows if row.get("trace_id")]
    if not trace_ids:
        return {
            "provenance_complete_rate": 0.0,
            "average_provenance_nodes": 0.0,
            "alignment_provider_provenance_rate": 0.0,
            "average_alignment_provider_nodes": 0.0,
            "average_timeline_edges": 0.0,
        }

    nodes = trace.get("nodes", [])
    edges = trace.get("edges", [])
    required_node_types = {"guard_event", "user_intent", "semantic_alignment", "tool_call", "decision", "policy_provenance"}
    complete = 0
    alignment_provider_complete = 0
    provenance_counts: list[int] = []
    alignment_provider_counts: list[int] = []
    edge_counts: list[int] = []
    for trace_id in trace_ids:
        trace_nodes = [node for node in nodes if str(node.get("trace_id")) == trace_id]
        node_types = {str(node.get("type")) for node in trace_nodes}
        if required_node_types.issubset(node_types):
            complete += 1
        alignment_provider_count = sum(1 for node in trace_nodes if str(node.get("type")) == "alignment_provider_provenance")
        if alignment_provider_count > 0:
            alignment_provider_complete += 1
        node_ids = {str(node.get("id")) for node in trace_nodes}
        provenance_counts.append(
            sum(
                1
                for node in trace_nodes
                if str(node.get("type"))
                in {"guard_event", "policy_provenance", "config_provenance", "source_provenance", "tool_provenance", "alignment_provider_provenance"}
            )
        )
        alignment_provider_counts.append(alignment_provider_count)
        edge_counts.append(sum(1 for edge in edges if str(edge.get("from")) in node_ids or str(edge.get("to")) in node_ids))
    return {
        "provenance_complete_rate": _ratio(complete, len(trace_ids)),
        "average_provenance_nodes": _average(provenance_counts),
        "alignment_provider_provenance_rate": _ratio(alignment_provider_complete, len(trace_ids)),
        "average_alignment_provider_nodes": _average(alignment_provider_counts),
        "average_timeline_edges": _average(edge_counts),
    }
