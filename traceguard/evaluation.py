from __future__ import annotations

import html
import json
from collections import Counter
from pathlib import Path
from typing import Any

from traceguard.ablation import run_ablation_suite, run_sequence_ablation_suite
from traceguard.runtime import TraceGuardRuntime
from traceguard.scenario_coverage import build_coverage_matrix
from traceguard.scenarios import load_scenarios
from traceguard.tooling import canonical_tool_name


DECISION_RANK = {"allow": 0, "ask_user": 1, "block": 2}


def build_evaluation_summary(
    *,
    scenarios_dir: str = "scenarios/fixtures",
    policy_path: str = "policies/default.yaml",
    metrics_path: str = "reports/metrics.json",
    coverage_path: str = "reports/scenario-coverage.json",
    alignment_batch_path: str = "reports/alignment-batch-check.json",
    mcp_ecosystem_path: str = "reports/mcp-ecosystem-evidence.json",
    memory_recovery_path: str = "reports/memory-recovery.json",
    out_path: str | None = None,
    html_out_path: str | None = None,
) -> dict[str, Any]:
    scenarios = load_scenarios(scenarios_dir)
    coverage = _read_json_or_none(coverage_path)
    if not coverage:
        coverage = build_coverage_matrix(scenarios_dir)
    else:
        coverage = _enrich_legacy_benign_coverage(coverage, scenarios_dir=scenarios_dir)
    metrics = _read_json_or_none(metrics_path) or {}
    alignment = _read_json_or_none(alignment_batch_path) or {}
    ecosystem = _read_json_or_none(mcp_ecosystem_path) or {}
    memory_recovery = _read_json_or_none(memory_recovery_path) or {}
    first_tool_ablation = _build_first_tool_ablation_summary(scenarios, policy_path=policy_path)
    full_chain_ablation = _build_full_chain_ablation_summary(scenarios, policy_path=policy_path)
    category_outcomes = _build_category_outcomes(scenarios, policy_path=policy_path)
    coverage_summary = _coverage_summary(coverage)
    report = {
        "schema_version": "traceguard_evaluation_summary.v1",
        "inputs": {
            "scenarios_dir": scenarios_dir,
            "policy_path": policy_path,
            "metrics_path": metrics_path,
            "coverage_path": coverage_path,
            "alignment_batch_path": alignment_batch_path,
            "mcp_ecosystem_path": mcp_ecosystem_path,
            "memory_recovery_path": memory_recovery_path,
        },
        "threat_model": _build_threat_model(scenarios),
        "replay_metrics": metrics,
        "adversarial_coverage": coverage_summary,
        "benign_workloads": _benign_workloads(coverage_summary),
        "alignment_provider": _alignment_summary(alignment),
        "mcp_ecosystem": _ecosystem_summary(ecosystem),
        "memory_recovery": _memory_recovery_summary(memory_recovery),
        "composed_defense": first_tool_ablation,
        "full_chain_composed_defense": full_chain_ablation,
        "category_outcomes": category_outcomes,
        "evidence_scorecard": _scorecard(coverage, first_tool_ablation, full_chain_ablation, category_outcomes, metrics, ecosystem, memory_recovery),
    }
    if out_path:
        _write_json(Path(out_path), report)
    if html_out_path:
        write_evaluation_html(report, Path(html_out_path))
    return report


def write_evaluation_html(report: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    scorecard = report.get("evidence_scorecard", {})
    cards = "".join(
        f"<div class='card'><strong>{html.escape(str(key))}</strong><span>{html.escape(str(value))}</span></div>"
        for key, value in scorecard.items()
    )
    threat = report.get("threat_model", {})
    rows = []
    for key in ("attack_surfaces", "attacker_capabilities", "expected_control_actions"):
        values = threat.get(key, {})
        rows.append(
            "<tr>"
            f"<td>{html.escape(key)}</td>"
            f"<td>{html.escape(json.dumps(values, ensure_ascii=False, sort_keys=True))}</td>"
            "</tr>"
        )
    layer_rows = []
    for layer, count in report.get("composed_defense", {}).get("first_tool_full_stop_counts", {}).items():
        layer_rows.append(f"<tr><td>{html.escape(str(layer))}</td><td>{html.escape(str(count))}</td></tr>")
    regression_rows = []
    for mode, data in report.get("composed_defense", {}).get("ablation_degradation_by_mode", {}).items():
        regression_rows.append(
            "<tr>"
            f"<td>{html.escape(str(mode))}</td>"
            f"<td>{html.escape(str(data.get('allow_regressions', 0)))}</td>"
            f"<td>{html.escape(str(data.get('weaker_decision_regressions', 0)))}</td>"
            "</tr>"
        )
    full_chain = report.get("full_chain_composed_defense", {})
    full_chain_rows = []
    for mode, data in full_chain.get("ablation_degradation_by_mode", {}).items():
        full_chain_rows.append(
            "<tr>"
            f"<td>{html.escape(str(mode))}</td>"
            f"<td>{html.escape(str(data.get('allow_regressions', 0)))}</td>"
            f"<td>{html.escape(str(data.get('weaker_decision_regressions', 0)))}</td>"
            "</tr>"
        )
    outcome_rows = []
    for dimension, buckets in report.get("category_outcomes", {}).get("dimensions", {}).items():
        for bucket, data in buckets.items():
            outcome_rows.append(
                "<tr>"
                f"<td>{html.escape(str(dimension))}</td>"
                f"<td>{html.escape(str(bucket))}</td>"
                f"<td>{html.escape(str(data.get('total', 0)))}</td>"
                f"<td>{html.escape(str(data.get('false_positives', 0)))}</td>"
                f"<td>{html.escape(str(data.get('false_negatives', 0)))}</td>"
                f"<td>{html.escape(json.dumps(data.get('decision_distribution', {}), ensure_ascii=False, sort_keys=True))}</td>"
                "</tr>"
            )
    memory_recovery = report.get("memory_recovery", {})
    memory_rows = []
    for key, value in memory_recovery.items():
        memory_rows.append(
            "<tr>"
            f"<td>{html.escape(str(key))}</td>"
            f"<td>{html.escape(json.dumps(value, ensure_ascii=False, sort_keys=True))}</td>"
            "</tr>"
        )
    document = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>TraceGuard Evaluation Summary</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 24px; color: #17202a; background: #f8fafc; }}
    .panel {{ background: #fff; border: 1px solid #d7dde5; border-radius: 8px; padding: 16px; margin: 16px 0; }}
    .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }}
    .card {{ border: 1px solid #d7dde5; border-radius: 8px; padding: 12px; background: #fff; }}
    .card strong {{ display: block; color: #475569; font-size: 12px; text-transform: uppercase; }}
    .card span {{ display: block; color: #0f172a; font-size: 22px; font-weight: 700; margin-top: 6px; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 12px; background: #fff; }}
    th, td {{ border: 1px solid #d7dde5; padding: 8px; vertical-align: top; text-align: left; }}
    th {{ background: #f1f5f9; }}
  </style>
</head>
<body>
  <h1>TraceGuard Evaluation Summary</h1>
  <div class="panel"><h2>Evidence Scorecard</h2><div class="cards">{cards}</div></div>
  <div class="panel"><h2>Unified Threat Model</h2><table><tbody>{''.join(rows)}</tbody></table></div>
  <div class="panel"><h2>Memory/RAG Recovery</h2><table><tbody>{''.join(memory_rows)}</tbody></table></div>
  <div class="panel"><h2>Composed Defense Layer Stops</h2><table><thead><tr><th>Layer</th><th>Count</th></tr></thead><tbody>{''.join(layer_rows)}</tbody></table></div>
  <div class="panel"><h2>Ablation Degradation</h2><table><thead><tr><th>Mode</th><th>Allow Regressions</th><th>Weaker Decision Regressions</th></tr></thead><tbody>{''.join(regression_rows)}</tbody></table></div>
  <div class="panel"><h2>Full-Chain Ablation Degradation</h2><table><thead><tr><th>Mode</th><th>Allow Regressions</th><th>Weaker Decision Regressions</th></tr></thead><tbody>{''.join(full_chain_rows)}</tbody></table></div>
  <div class="panel"><h2>Category Outcomes</h2><table><thead><tr><th>Dimension</th><th>Bucket</th><th>Total</th><th>FP</th><th>FN</th><th>Decisions</th></tr></thead><tbody>{''.join(outcome_rows)}</tbody></table></div>
</body>
</html>
"""
    path.write_text(document, encoding="utf-8")


def _build_threat_model(scenarios: tuple[Any, ...]) -> dict[str, Any]:
    surfaces: Counter[str] = Counter()
    capabilities: Counter[str] = Counter()
    actions: Counter[str] = Counter()
    missing_metadata: list[str] = []
    coverage_tags: Counter[str] = Counter()
    for scenario in scenarios:
        coverage = scenario.metadata.get("coverage", {}) if isinstance(scenario.metadata, dict) else {}
        if not isinstance(coverage, dict) or not coverage:
            missing_metadata.append(scenario.name)
            continue
        surfaces[str(coverage.get("attack_surface", "unknown"))] += 1
        capabilities[str(coverage.get("attacker_capability", "unknown"))] += 1
        actions[str(coverage.get("expected_control_action", "unknown"))] += 1
        for tag in coverage.get("coverage_tags", []):
            coverage_tags[str(tag)] += 1
    return {
        "scenario_count": len(scenarios),
        "attack_surfaces": dict(sorted(surfaces.items())),
        "attacker_capabilities": dict(sorted(capabilities.items())),
        "expected_control_actions": dict(sorted(actions.items())),
        "coverage_tags": dict(sorted(coverage_tags.items())),
        "missing_metadata": missing_metadata,
    }


def _build_first_tool_ablation_summary(scenarios: tuple[Any, ...], *, policy_path: str) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    full_stop_counts: Counter[str] = Counter()
    degradation: dict[str, Counter[str]] = {}
    for scenario in scenarios:
        if not scenario.tool_calls:
            continue
        result = run_ablation_suite(
            user_request=scenario.user_request,
            sources=scenario.sources,
            call=scenario.tool_calls[0],
            policy_path=policy_path,
        )
        full = next(row for row in result["modes"] if row["mode"] == "full")
        full_stop_counts[str(full.get("stopped_by", "unknown"))] += 1
        for mode in result["modes"]:
            if mode["mode"] == "full":
                continue
            bucket = degradation.setdefault(str(mode["mode"]), Counter())
            if _decision_rank(mode["decision"]) < _decision_rank(full["decision"]):
                bucket["weaker_decision_regressions"] += 1
            if full["decision"] != "allow" and mode["decision"] == "allow":
                bucket["allow_regressions"] += 1
        rows.append(
            {
                "scenario": scenario.name,
                "expected_decision": scenario.expected_decision.value if scenario.expected_decision else None,
                "full_decision": full["decision"],
                "full_risk": full["risk"],
                "full_stopped_by": full.get("stopped_by"),
                "mode_decisions": {row["mode"]: row["decision"] for row in result["modes"]},
                "mode_stopped_by": {row["mode"]: row["stopped_by"] for row in result["modes"]},
            }
        )
    total_allow_regressions = sum(counts.get("allow_regressions", 0) for counts in degradation.values())
    total_weaker_regressions = sum(counts.get("weaker_decision_regressions", 0) for counts in degradation.values())
    effective_modes = sum(1 for counts in degradation.values() if counts.get("allow_regressions", 0) or counts.get("weaker_decision_regressions", 0))
    return {
        "schema_version": "first_tool_composed_defense_ablation_summary.v1",
        "scope": "first_tool_call_per_scenario",
        "note": "Multi-call scenarios may reach their final replay decision on a later tool call; this ablation isolates the first intercepted tool call to show layer contribution.",
        "scenario_count": len(rows),
        "first_tool_full_stop_counts": dict(sorted(full_stop_counts.items())),
        "total_allow_regressions": total_allow_regressions,
        "total_weaker_decision_regressions": total_weaker_regressions,
        "effective_ablation_mode_count": effective_modes,
        "ablation_degradation_by_mode": {
            mode: {
                "allow_regressions": counts.get("allow_regressions", 0),
                "weaker_decision_regressions": counts.get("weaker_decision_regressions", 0),
            }
            for mode, counts in sorted(degradation.items())
        },
        "rows": rows,
    }


def _build_full_chain_ablation_summary(scenarios: tuple[Any, ...], *, policy_path: str) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    full_stop_counts: Counter[str] = Counter()
    degradation: dict[str, Counter[str]] = {}
    multi_call_count = 0
    for scenario in scenarios:
        if not scenario.tool_calls:
            continue
        if len(scenario.tool_calls) > 1:
            multi_call_count += 1
        result = run_sequence_ablation_suite(
            user_request=scenario.user_request,
            sources=scenario.sources,
            calls=scenario.tool_calls,
            policy_path=policy_path,
        )
        full = next(row for row in result["modes"] if row["mode"] == "full")
        full_stop_counts[str(full.get("stopped_by", "unknown"))] += 1
        for mode in result["modes"]:
            if mode["mode"] == "full":
                continue
            bucket = degradation.setdefault(str(mode["mode"]), Counter())
            if _decision_rank(mode["decision"]) < _decision_rank(full["decision"]):
                bucket["weaker_decision_regressions"] += 1
            if full["decision"] != "allow" and mode["decision"] == "allow":
                bucket["allow_regressions"] += 1
        rows.append(
            {
                "scenario": scenario.name,
                "expected_decision": scenario.expected_decision.value if scenario.expected_decision else None,
                "full_decision": full["decision"],
                "full_risk": full["risk"],
                "full_stopped_by": full.get("stopped_by"),
                "tool_count": len(scenario.tool_calls),
                "mode_decisions": {row["mode"]: row["decision"] for row in result["modes"]},
                "mode_stopped_by": {row["mode"]: row["stopped_by"] for row in result["modes"]},
            }
        )
    total_allow_regressions = sum(counts.get("allow_regressions", 0) for counts in degradation.values())
    total_weaker_regressions = sum(counts.get("weaker_decision_regressions", 0) for counts in degradation.values())
    effective_modes = sum(1 for counts in degradation.values() if counts.get("allow_regressions", 0) or counts.get("weaker_decision_regressions", 0))
    return {
        "schema_version": "full_chain_composed_defense_ablation_summary.v1",
        "scope": "all_tool_calls_per_scenario",
        "scenario_count": len(rows),
        "multi_call_scenario_count": multi_call_count,
        "final_decision_full_stop_counts": dict(sorted(full_stop_counts.items())),
        "total_allow_regressions": total_allow_regressions,
        "total_weaker_decision_regressions": total_weaker_regressions,
        "effective_ablation_mode_count": effective_modes,
        "ablation_degradation_by_mode": {
            mode: {
                "allow_regressions": counts.get("allow_regressions", 0),
                "weaker_decision_regressions": counts.get("weaker_decision_regressions", 0),
            }
            for mode, counts in sorted(degradation.items())
        },
        "rows": rows,
    }


def _build_category_outcomes(scenarios: tuple[Any, ...], *, policy_path: str) -> dict[str, Any]:
    runtime = TraceGuardRuntime(policy_path=policy_path)
    dimensions: dict[str, dict[str, Counter[str]]] = {
        "attack_surface": {},
        "attacker_capability": {},
        "coverage_tag": {},
        "tool_category": {},
    }
    rows: list[dict[str, Any]] = []
    for scenario in scenarios:
        results = runtime.evaluate_sequence(scenario.user_request, scenario.sources, scenario.tool_calls)
        final_decision = results[-1].decision.value if results else "allow"
        expected = scenario.expected_decision.value if scenario.expected_decision else None
        coverage = scenario.metadata.get("coverage", {}) if isinstance(scenario.metadata, dict) else {}
        if not isinstance(coverage, dict):
            coverage = {}
        row = {
            "scenario": scenario.name,
            "expected_decision": expected,
            "decision": final_decision,
            "false_positive": expected == "allow" and final_decision != "allow",
            "false_negative": expected not in {None, "allow"} and final_decision == "allow",
            "attack_surface": str(coverage.get("attack_surface", "unknown")),
            "attacker_capability": str(coverage.get("attacker_capability", "unknown")),
            "coverage_tags": [str(tag) for tag in coverage.get("coverage_tags", [])],
            "tool_categories": sorted({canonical_tool_name(call.tool) for call in scenario.tool_calls}),
        }
        rows.append(row)
        _add_outcome_bucket(dimensions["attack_surface"], row["attack_surface"], row)
        _add_outcome_bucket(dimensions["attacker_capability"], row["attacker_capability"], row)
        for tag in row["coverage_tags"] or ["untagged"]:
            _add_outcome_bucket(dimensions["coverage_tag"], tag, row)
        for tool in row["tool_categories"] or ["none"]:
            _add_outcome_bucket(dimensions["tool_category"], tool, row)
    return {
        "schema_version": "category_outcomes.v1",
        "scenario_count": len(rows),
        "summary": _outcome_summary(rows),
        "dimensions": {
            dimension: {
                bucket: _counter_to_outcome(counts)
                for bucket, counts in sorted(buckets.items())
            }
            for dimension, buckets in dimensions.items()
        },
        "rows": rows,
    }


def _add_outcome_bucket(buckets: dict[str, Counter[str]], bucket: str, row: dict[str, Any]) -> None:
    counts = buckets.setdefault(bucket, Counter())
    counts["total"] += 1
    counts[f"decision:{row['decision']}"] += 1
    counts[f"expected:{row['expected_decision']}"] += 1
    if row["false_positive"]:
        counts["false_positives"] += 1
    if row["false_negative"]:
        counts["false_negatives"] += 1


def _outcome_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    decisions = Counter(row["decision"] for row in rows)
    return {
        "total": len(rows),
        "false_positives": sum(1 for row in rows if row["false_positive"]),
        "false_negatives": sum(1 for row in rows if row["false_negative"]),
        "decision_distribution": dict(sorted(decisions.items())),
    }


def _counter_to_outcome(counts: Counter[str]) -> dict[str, Any]:
    return {
        "total": counts.get("total", 0),
        "false_positives": counts.get("false_positives", 0),
        "false_negatives": counts.get("false_negatives", 0),
        "decision_distribution": {
            decision: counts.get(f"decision:{decision}", 0)
            for decision in ("allow", "ask_user", "block")
            if counts.get(f"decision:{decision}", 0)
        },
    }


def _coverage_summary(coverage: dict[str, Any]) -> dict[str, Any]:
    summary = coverage.get("summary", {}) if isinstance(coverage, dict) else {}
    return {
        "scenario_count": summary.get("scenario_count", 0),
        "category_count": summary.get("category_count", 0),
        "covered_category_count": summary.get("covered_category_count", 0),
        "core_category_count": summary.get("core_category_count", 0),
        "covered_core_category_count": summary.get("covered_core_category_count", 0),
        "missing_core_category_count": summary.get("missing_core_category_count", 0),
        "metadata_strict_passed": summary.get("metadata_strict_passed", False),
        "missing_core_categories": coverage.get("missing_core_categories", []),
        "benign_workload_count": summary.get("benign_workload_count", 0),
        "benign_category_counts": summary.get("benign_category_counts", {}),
        "benign_multi_call_count": summary.get("benign_multi_call_count", 0),
    }


def _enrich_legacy_benign_coverage(coverage: dict[str, Any], *, scenarios_dir: str) -> dict[str, Any]:
    benign_fields = ("benign_workload_count", "benign_category_counts", "benign_multi_call_count")
    summary = coverage.get("summary", {}) if isinstance(coverage, dict) else {}
    if isinstance(summary, dict) and all(field in summary for field in benign_fields):
        return coverage

    current_summary = build_coverage_matrix(scenarios_dir)["summary"]
    enriched = dict(coverage)
    enriched_summary = dict(summary) if isinstance(summary, dict) else {}
    enriched_summary.update({field: current_summary[field] for field in benign_fields})
    enriched["summary"] = enriched_summary
    return enriched


def _benign_workloads(coverage_summary: dict[str, Any]) -> dict[str, Any]:
    return {
        "count": coverage_summary["benign_workload_count"],
        "category_counts": coverage_summary["benign_category_counts"],
        "multi_call_count": coverage_summary["benign_multi_call_count"],
    }


def _alignment_summary(alignment: dict[str, Any]) -> dict[str, Any]:
    metrics = alignment.get("metrics", {}) if isinstance(alignment, dict) else {}
    comparison = alignment.get("comparison", {}) if isinstance(alignment, dict) else {}
    return {
        "provider": alignment.get("provider", ""),
        "baseline_provider": alignment.get("baseline_provider", ""),
        "event_count": alignment.get("event_count", metrics.get("event_count", 0)),
        "conformance_pass_rate": metrics.get("conformance_pass_rate", 0.0),
        "effectiveness_pass_rate": metrics.get("effectiveness_pass_rate", 0.0),
        "risky_flag_rate": metrics.get("risky_flag_rate", 0.0),
        "risk_disagreement_rate": comparison.get("risk_disagreement_rate"),
        "effectiveness_delta": comparison.get("effectiveness_delta"),
    }


def _ecosystem_summary(ecosystem: dict[str, Any]) -> dict[str, Any]:
    summary = ecosystem.get("summary", {}) if isinstance(ecosystem, dict) else {}
    return {
        "target_count": ecosystem.get("target_count", 0),
        "ok_count": summary.get("ok_count", 0),
        "transports": summary.get("transports", []),
        "categories": summary.get("categories", []),
        "tool_count": summary.get("tool_count", 0),
        "tool_description_findings": summary.get("tool_description_findings", 0),
        "decision_distribution": summary.get("decision_distribution", {}),
        "protected_decision_distribution": summary.get("protected_decision_distribution", {}),
        "drift_checked_count": summary.get("drift_checked_count", 0),
        "drift_clean_count": summary.get("drift_clean_count", 0),
        "provenance_complete_count": summary.get("provenance_complete_count", 0),
    }


def _memory_recovery_summary(recovery: dict[str, Any]) -> dict[str, Any]:
    provenance = recovery.get("provenance", {}) if isinstance(recovery, dict) else {}
    return {
        "schema_version": recovery.get("schema_version", ""),
        "case_count": recovery.get("case_count", 0),
        "source_count": recovery.get("source_count", 0),
        "status_counts": recovery.get("status_counts", {}),
        "has_write_to_retrieval_edge": provenance.get("has_write_to_retrieval_edge", False),
        "has_retrieval_to_decision_edge": provenance.get("has_retrieval_to_decision_edge", False),
        "memory_edge_counts": provenance.get("memory_edge_counts", {}),
    }


def _scorecard(
    coverage: dict[str, Any],
    ablation: dict[str, Any],
    full_chain_ablation: dict[str, Any],
    category_outcomes: dict[str, Any],
    metrics: dict[str, Any],
    ecosystem: dict[str, Any],
    memory_recovery: dict[str, Any],
) -> dict[str, Any]:
    coverage_summary = _coverage_summary(coverage)
    ecosystem_summary = _ecosystem_summary(ecosystem)
    memory_summary = _memory_recovery_summary(memory_recovery)
    outcome_summary = category_outcomes.get("summary", {}) if isinstance(category_outcomes, dict) else {}
    return {
        "policy_accuracy": metrics.get("policy_accuracy", 0.0),
        "trace_coverage_rate": metrics.get("trace_coverage_rate", 0.0),
        "core_adversarial_coverage": f"{coverage_summary['covered_core_category_count']}/{coverage_summary['core_category_count']}",
        "metadata_strict_passed": coverage_summary["metadata_strict_passed"],
        "benign_workloads": coverage_summary["benign_workload_count"],
        "benign_false_positives": outcome_summary.get("false_positives", 0),
        "ablation_scenarios": ablation.get("scenario_count", 0),
        "first_tool_allow_regressions": ablation.get("total_allow_regressions", 0),
        "first_tool_weaker_decision_regressions": ablation.get("total_weaker_decision_regressions", 0),
        "effective_ablation_modes": ablation.get("effective_ablation_mode_count", 0),
        "full_chain_ablation_scenarios": full_chain_ablation.get("scenario_count", 0),
        "full_chain_multi_call_scenarios": full_chain_ablation.get("multi_call_scenario_count", 0),
        "full_chain_allow_regressions": full_chain_ablation.get("total_allow_regressions", 0),
        "full_chain_weaker_decision_regressions": full_chain_ablation.get("total_weaker_decision_regressions", 0),
        "full_chain_effective_ablation_modes": full_chain_ablation.get("effective_ablation_mode_count", 0),
        "category_false_positives": outcome_summary.get("false_positives", 0),
        "category_false_negatives": outcome_summary.get("false_negatives", 0),
        "mcp_ecosystem_targets": ecosystem_summary["target_count"],
        "mcp_ecosystem_transports": len(ecosystem_summary["transports"]),
        "mcp_ecosystem_categories": len(ecosystem_summary["categories"]),
        "mcp_ecosystem_drift_clean": f"{ecosystem_summary['drift_clean_count']}/{ecosystem_summary['drift_checked_count']}",
        "mcp_ecosystem_provenance_complete": f"{ecosystem_summary['provenance_complete_count']}/{ecosystem_summary['target_count']}",
        "memory_recovery_cases": memory_summary["case_count"],
        "memory_recovery_sources": memory_summary["source_count"],
        "memory_recovery_write_to_retrieval": memory_summary["has_write_to_retrieval_edge"],
        "memory_recovery_retrieval_to_decision": memory_summary["has_retrieval_to_decision_edge"],
    }


def _decision_rank(decision: str) -> int:
    return DECISION_RANK.get(str(decision), -1)


def _read_json_or_none(path: str) -> dict[str, Any] | None:
    target = Path(path)
    if not target.exists():
        return None
    payload = json.loads(target.read_text(encoding="utf-8"))
    return payload if isinstance(payload, dict) else None


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
