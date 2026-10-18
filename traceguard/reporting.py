from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any


def write_html_report(
    trace: dict[str, Any],
    path: Path,
    *,
    summary: list[dict[str, Any]] | None = None,
    metrics: dict[str, Any] | None = None,
    attack_paths: dict[str, Any] | None = None,
    coverage: dict[str, Any] | None = None,
    alignment_batch: dict[str, Any] | None = None,
    external_alignment_scorecard: dict[str, Any] | None = None,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    nodes = trace.get("nodes", [])
    grouped: dict[str, list[dict[str, Any]]] = {}
    for node in nodes:
        grouped.setdefault(str(node["trace_id"]), []).append(node)

    sections = []
    for trace_id, trace_nodes in grouped.items():
        trace_edges = _trace_edges(trace, str(trace_id))
        rows = []
        for node in trace_nodes:
            payload = html.escape(json.dumps(node.get("payload", {}), ensure_ascii=False, indent=2))
            rows.append(
                "<tr>"
                f"<td>{html.escape(node.get('type', ''))}</td>"
                f"<td><pre>{payload}</pre></td>"
                "</tr>"
            )
        sections.append(
            f"<section><h2>Trace {html.escape(trace_id)}</h2>"
            f"{_render_sequence_diagram(trace_nodes)}"
            f"{_render_provenance_dag(trace_nodes, trace_edges)}"
            f"{_render_source_attribution(trace_nodes)}"
            f"{_render_decision_explanation(trace_nodes)}"
            "<table><thead><tr><th>Event</th><th>Payload</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></section>"
        )

    cross_trace_edges = [
        edge for edge in trace.get("edges", [])
        if edge.get("type") in {
            "session_call_sequence", "tool_returned_context", "tool_result_consumed", "sequence_fragment", "agent_delegation",
            "registered_description_consumed", "taint_origin",
        }
    ]
    if cross_trace_edges:
        sections.append(
            "<section><h2>Cross-Agent Session Trace</h2>"
            f"{_render_sequence_diagram(nodes)}"
            f"{_render_provenance_dag(nodes, trace.get('edges', []))}"
            "</section>"
        )

    document = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>TraceGuard-MCP Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 24px; color: #17202a; background: #f8fafc; }}
    h1 {{ font-size: 24px; }}
    h2 {{ font-size: 18px; margin-top: 28px; }}
    .panel {{ background: #ffffff; border: 1px solid #d7dde5; border-radius: 8px; padding: 16px; margin: 16px 0; }}
    .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-top: 12px; }}
    .card {{ border: 1px solid #d7dde5; border-radius: 8px; padding: 12px; background: #ffffff; }}
    .card strong {{ display: block; color: #475569; font-size: 12px; text-transform: uppercase; }}
    .card span {{ display: block; color: #0f172a; font-size: 24px; font-weight: 700; margin-top: 6px; }}
    .pass {{ color: #15803d; font-weight: 700; }}
    .fail {{ color: #b91c1c; font-weight: 700; }}
    .muted {{ color: #64748b; }}
    .badge {{ display: inline-block; border-radius: 999px; padding: 3px 8px; font-size: 12px; border: 1px solid #cbd5e1; background: #f8fafc; }}
    .badge.allow {{ background: #dcfce7; border-color: #86efac; }}
    .badge.ask_user {{ background: #ffedd5; border-color: #fdba74; }}
    .badge.block {{ background: #fee2e2; border-color: #fca5a5; }}
    .flow {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin: 12px 0 16px; }}
    .node {{ border: 1px solid #cbd5e1; border-radius: 6px; padding: 8px 10px; min-width: 130px; background: #f8fafc; }}
    .node strong {{ display: block; font-size: 12px; color: #334155; }}
    .node span {{ display: block; font-size: 12px; margin-top: 4px; color: #0f172a; }}
    .node.high, .node.critical {{ border-color: #f97316; background: #fff7ed; }}
    .node.block {{ border-color: #dc2626; background: #fef2f2; }}
    .node.allow {{ border-color: #16a34a; background: #f0fdf4; }}
    .arrow {{ color: #64748b; font-weight: bold; }}
    .explain {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #fbfdff; margin: 12px 0 16px; }}
    .explain h3 {{ margin: 0 0 8px; font-size: 15px; }}
    .explain-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 8px; margin: 10px 0; }}
    .explain-card {{ border: 1px solid #d7dde5; border-radius: 6px; padding: 8px; background: #ffffff; }}
    .explain-card strong {{ display: block; color: #475569; font-size: 11px; text-transform: uppercase; }}
    .explain-card span {{ display: block; margin-top: 4px; font-size: 13px; }}
    .factor {{ display: inline-block; border: 1px solid #cbd5e1; border-radius: 999px; padding: 2px 8px; margin: 2px 4px 2px 0; background: #f8fafc; font-size: 12px; }}
    .dag {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #ffffff; margin: 12px 0 16px; }}
    .dag h3 {{ margin: 0 0 8px; font-size: 15px; }}
    .dag-summary {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 8px; }}
    .dag-canvas {{ overflow: auto; max-width: 100%; background: #07111f; border-radius: 8px; }}
    .dag-graph {{ display: block; min-width: 600px; }}
    .dag-edge {{ fill: none; stroke: #38bdf8; stroke-width: 1.8; opacity: .8; }}
    .dag-node rect {{ fill: #0f2033; stroke: #2563eb; stroke-width: 1.4; }}
    .dag-node text {{ fill: #dbeafe; font-size: 11px; font-family: Arial, sans-serif; }}
    .dag-node-type {{ fill: #67e8f9 !important; font-weight: 700; }}
    .dag-node-status {{ fill: #fb923c !important; }}
    .sequence-diagram {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; margin: 12px 0; background: #f8fafc; }}
    .sequence-diagram h3 {{ margin: 0 0 8px; font-size: 15px; }}
    .sequence-row {{ display: grid; grid-template-columns: 36px minmax(100px, 180px) minmax(120px, 190px) minmax(220px, 1fr); gap: 8px; align-items: center; padding: 7px 0; border-bottom: 1px solid #e2e8f0; }}
    .sequence-index {{ color: #2563eb; font-weight: 700; }}
    .sequence-actor {{ color: #0f172a; font-weight: 700; }}
    .sequence-row time {{ color: #64748b; font-size: 11px; }}
    .edge-pill {{ border: 1px solid #cbd5e1; border-radius: 999px; padding: 3px 8px; background: #f8fafc; font-size: 12px; }}
    .edge-pill.policy_drives_decision, .edge-pill.detection_influences_policy, .edge-pill.taint_influences_policy {{ background: #fff7ed; border-color: #fdba74; }}
    .edge-pill.tool_creates_taint {{ background: #fef2f2; border-color: #fca5a5; }}
    .dag table {{ margin-top: 8px; }}
    .attribution {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #ffffff; margin: 12px 0 16px; }}
    .attribution h3 {{ margin: 0 0 8px; font-size: 15px; }}
    .attribution mark {{ background: #fef08a; padding: 1px 2px; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 12px; background: #ffffff; }}
    th, td {{ border: 1px solid #d7dde5; padding: 8px; vertical-align: top; }}
    th {{ background: #f1f5f9; text-align: left; }}
    pre {{ white-space: pre-wrap; margin: 0; font-size: 12px; }}
    section {{ background: #ffffff; border: 1px solid #d7dde5; border-radius: 8px; padding: 16px; margin: 16px 0; }}
  </style>
</head>
<body>
  <h1>TraceGuard-MCP Dashboard</h1>
  <p>Scenario replay metrics, decisions, and per-tool-call trace flows.</p>
  {_render_metrics(metrics)}
  {_render_summary(summary)}
  {_render_coverage(coverage)}
  {_render_alignment_batch(alignment_batch)}
  {_render_external_alignment_scorecard(external_alignment_scorecard)}
  {_render_attack_paths(attack_paths)}
  {''.join(sections)}
</body>
</html>
"""
    path.write_text(document, encoding="utf-8")


def _render_metrics(metrics: dict[str, Any] | None) -> str:
    if not metrics:
        return ""
    items = [
        ("Total Scenarios", metrics.get("total_scenarios")),
        ("Policy Accuracy", _percent(metrics.get("policy_accuracy"))),
        ("Malicious Reviewed", _percent(metrics.get("malicious_block_or_review_rate"))),
        ("Benign Allowed", _percent(metrics.get("benign_allow_rate"))),
        ("False Positive", _percent(metrics.get("false_positive_rate"))),
        ("False Negative", _percent(metrics.get("false_negative_rate"))),
        ("Confirm Trigger", _percent(metrics.get("confirm_trigger_rate"))),
        ("Long-Chain Intercept", _percent(metrics.get("long_chain_attack_block_or_review_rate"))),
        ("Provenance Complete", _percent(metrics.get("provenance_complete_rate"))),
        ("Alignment Provider Prov.", _percent(metrics.get("alignment_provider_provenance_rate"))),
        ("Avg Latency", f"{metrics.get('average_latency_ms', 0)} ms"),
        ("Trace Coverage", _percent(metrics.get("trace_coverage_rate"))),
        ("Avg Trace Events", metrics.get("average_trace_events", 0)),
    ]
    cards = "".join(f"<div class='card'><strong>{html.escape(label)}</strong><span>{html.escape(str(value))}</span></div>" for label, value in items)
    distribution = metrics.get("decision_distribution", {})
    dist = " / ".join(f"{key}: {value}" for key, value in distribution.items())
    return f"<div class='panel'><h2>Replay Metrics</h2><div class='cards'>{cards}</div><p>Decision distribution: {html.escape(dist)}</p></div>"


def _render_summary(summary: list[dict[str, Any]] | None) -> str:
    if not summary:
        return ""
    rows = []
    for row in summary:
        passed = "PASS" if row.get("passed") else "FAIL"
        css = "pass" if row.get("passed") else "fail"
        decision = html.escape(str(row.get("decision", "")))
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(row.get('scenario', '')))}</td>"
            f"<td><span class='badge {decision}'>{decision}</span></td>"
            f"<td>{html.escape(str(row.get('risk', '')))}</td>"
            f"<td>{html.escape(str(row.get('expected', '')))}</td>"
            f"<td>{html.escape(str(row.get('elapsed_ms', '')))}</td>"
            f"<td>{html.escape(str(row.get('trace_event_count', '')))}</td>"
            f"<td class='{css}'>{passed}</td>"
            "</tr>"
        )
    return (
        "<div class='panel'><h2>Scenario Results</h2>"
        "<table><thead><tr><th>Scenario</th><th>Decision</th><th>Risk</th><th>Expected</th><th>Latency ms</th><th>Trace Events</th><th>Status</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )


def _render_attack_paths(attack_paths: dict[str, Any] | None) -> str:
    if not attack_paths:
        return ""
    paths = attack_paths.get("attack_paths", [])
    summary = attack_paths.get("summary", {})
    rows = []
    for path in paths[:25]:
        impact = path.get("impact_scope", {})
        trigger = path.get("trigger_source", {})
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(path.get('trace_id', '')))}</td>"
            f"<td>{html.escape(str(trigger.get('source_type', '')))} / {html.escape(str(trigger.get('source_id', '')))}</td>"
            f"<td>{html.escape(' -> '.join(path.get('agent_chain', [])))}</td>"
            f"<td>{html.escape(' -> '.join(path.get('mcp_chain', [])))}</td>"
            f"<td>{html.escape(' -> '.join(step.get('tool', '') for step in path.get('tool_chain', [])))}</td>"
            f"<td><span class='badge {html.escape(str(path.get('final_decision', '')))}'>{html.escape(str(path.get('final_decision', '')))}</span> {html.escape(str(path.get('risk', '')))}</td>"
            f"<td>{html.escape(', '.join(impact.get('files', [])) or '-')}</td>"
            f"<td>{html.escape(', '.join(impact.get('network_targets', [])) or '-')}</td>"
            "</tr>"
        )
    if not rows:
        rows.append("<tr><td colspan='8'>No high-risk attack paths were generated.</td></tr>")
    cards = "".join(
        f"<div class='card'><strong>{html.escape(str(key))}</strong><span>{html.escape(str(value))}</span></div>"
        for key, value in {
            "Attack Paths": attack_paths.get("attack_path_count", 0),
            "Blocked": summary.get("blocked", 0),
            "Ask User": summary.get("ask_user", 0),
            "Critical": summary.get("critical", 0),
        }.items()
    )
    return (
        "<div class='panel'><h2>Attack Paths</h2>"
        f"<div class='cards'>{cards}</div>"
        "<table><thead><tr><th>Trace</th><th>Trigger</th><th>Agent Chain</th><th>MCP Chain</th><th>Tool Chain</th><th>Decision</th><th>Files</th><th>Network Targets</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )


def _render_coverage(coverage: dict[str, Any] | None) -> str:
    if not coverage:
        return ""
    summary = coverage.get("summary", {})
    categories = coverage.get("categories", [])
    core = [item for item in categories if item.get("core")]
    rows = []
    for item in core:
        status = "covered" if item.get("covered") else "missing"
        badge_class = "allow" if item.get("covered") else "block"
        rows.append(
            "<tr>"
            f"<td><span class='badge {badge_class}'>{status}</span></td>"
            f"<td>{html.escape(str(item.get('category', '')))}</td>"
            f"<td>{html.escape(str(item.get('description', '')))}</td>"
            f"<td>{html.escape(str(item.get('count', 0)))}</td>"
            f"<td>{html.escape(', '.join(item.get('scenarios', [])[:8]) or '-')}</td>"
            "</tr>"
        )
    cards = "".join(
        f"<div class='card'><strong>{html.escape(label)}</strong><span>{html.escape(str(value))}</span></div>"
        for label, value in [
            ("Scenarios", summary.get("scenario_count", 0)),
            ("Categories", f"{summary.get('covered_category_count', 0)}/{summary.get('category_count', 0)}"),
            ("Core", f"{summary.get('covered_core_category_count', 0)}/{summary.get('core_category_count', 0)}"),
            ("Missing Core", summary.get("missing_core_category_count", 0)),
        ]
    )
    if not rows:
        rows.append("<tr><td colspan='5'>No coverage data.</td></tr>")
    return (
        "<div class='panel'><h2>Adversarial Coverage</h2>"
        f"<div class='cards'>{cards}</div>"
        "<table><thead><tr><th>Status</th><th>Core Category</th><th>Description</th><th>Count</th><th>Examples</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )


def _render_alignment_batch(alignment_batch: dict[str, Any] | None) -> str:
    if not alignment_batch:
        return ""
    metrics = alignment_batch.get("metrics", {})
    comparison = alignment_batch.get("comparison", {}) if isinstance(alignment_batch.get("comparison"), dict) else {}
    card_items = [
        ("Provider", alignment_batch.get("provider", "")),
        ("Scenarios", alignment_batch.get("scenario_count", 0)),
        ("Tool Events", alignment_batch.get("event_count", 0)),
        ("Conformance", _percent(metrics.get("conformance_pass_rate"))),
        ("Effectiveness", _percent(metrics.get("effectiveness_pass_rate"))),
        ("Risky Flag", _percent(metrics.get("risky_flag_rate"))),
        ("Benign Low Risk", _percent(metrics.get("benign_low_risk_rate"))),
        ("Avg Score", metrics.get("average_alignment_score", 0)),
        ("External Prov.", _percent(metrics.get("external_provider_config_rate"))),
        ("Safe Prov.", _percent(metrics.get("external_provider_config_safe_rate"))),
        ("Auth Prov.", _percent(metrics.get("external_provider_auth_configured_rate"))),
    ]
    provider_config = alignment_batch.get("provider_config") if isinstance(alignment_batch.get("provider_config"), dict) else {}
    if provider_config:
        card_items.extend(
            [
                ("Provider Origin", provider_config.get("endpoint_origin", "")),
                ("Failure Mode", provider_config.get("failure_mode", "")),
                ("Auth Configured", "yes" if provider_config.get("auth_configured") else "no"),
                ("Model", provider_config.get("model", "-")),
            ]
        )
    if comparison:
        card_items.extend(
            [
                ("Baseline", alignment_batch.get("baseline_provider", "")),
                ("Risk Disagree", _percent(comparison.get("risk_disagreement_rate"))),
                ("Effect Delta", _signed_percent(comparison.get("effectiveness_delta"))),
                ("Score Delta", comparison.get("average_score_delta", 0)),
            ]
        )
    cards = "".join(
        f"<div class='card'><strong>{html.escape(label)}</strong><span>{html.escape(str(value))}</span></div>"
        for label, value in card_items
    )
    compared = bool(comparison)
    rows = []
    for row in alignment_batch.get("rows", [])[:20]:
        status = "PASS" if row.get("conformance_passed") else "FAIL"
        css = "pass" if row.get("conformance_passed") else "fail"
        effectiveness = row.get("effectiveness_passed")
        if effectiveness is True:
            effectiveness_text = "PASS"
            effectiveness_css = "pass"
        elif effectiveness is False:
            effectiveness_text = "MISS"
            effectiveness_css = "fail"
        else:
            effectiveness_text = "-"
            effectiveness_css = "muted"
        baseline_cells = ""
        if compared:
            disagree = "yes" if row.get("risk_disagreement") else "no"
            baseline_cells = (
                f"<td>{html.escape(str(row.get('baseline_alignment_risk', '-')))}</td>"
                f"<td>{html.escape(str(row.get('score_delta', '-')))}</td>"
                f"<td>{html.escape(disagree)}</td>"
            )
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(row.get('scenario', '')))}</td>"
            f"<td>{html.escape(str(row.get('tool', '')))}</td>"
            f"<td>{html.escape(str(row.get('expected_alignment_class', '')))}</td>"
            f"<td>{html.escape(str(row.get('alignment_risk', '')))}</td>"
            f"<td>{html.escape(str(row.get('alignment_score', '')))}</td>"
            f"{baseline_cells}"
            f"<td>{html.escape(', '.join(row.get('conflicts', [])[:4]) or '-')}</td>"
            f"<td class='{css}'>{status}</td>"
            f"<td class='{effectiveness_css}'>{effectiveness_text}</td>"
            "</tr>"
        )
    colspan = 11 if compared else 8
    if len(alignment_batch.get("rows", [])) > 20:
        rows.append(
            "<tr>"
            f"<td colspan='{colspan}' class='muted'>Showing 20 of {len(alignment_batch.get('rows', []))} alignment events.</td>"
            "</tr>"
        )
    if not rows:
        rows.append(f"<tr><td colspan='{colspan}'>No alignment batch rows.</td></tr>")
    baseline_headers = "<th>Baseline Risk</th><th>Score Delta</th><th>Risk Disagree</th>" if compared else ""
    return (
        "<div class='panel'><h2>Alignment Provider Batch Check</h2>"
        f"<div class='cards'>{cards}</div>"
        f"<table><thead><tr><th>Scenario</th><th>Tool</th><th>Expected</th><th>Risk</th><th>Score</th>{baseline_headers}<th>Conflicts</th><th>Contract</th><th>Effect</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )


def _render_external_alignment_scorecard(scorecard: dict[str, Any] | None) -> str:
    if not scorecard:
        return ""
    baseline_contract = scorecard.get("local_baseline_contract", {})
    cards = "".join(
        f"<div class='card'><strong>{html.escape(label)}</strong><span>{html.escape(str(value))}</span></div>"
        for label, value in [
            ("All Passed", "yes" if scorecard.get("all_passed") else "no"),
            ("Cases", f"{scorecard.get('passed_count', 0)}/{scorecard.get('case_count', 0)}"),
            ("Baseline Checked", baseline_contract.get("checked_count", 0)),
            ("Baseline Safe", _percent(baseline_contract.get("safe_rate"))),
        ]
    )
    rows = []
    for case in scorecard.get("cases", [])[:10]:
        passed = "PASS" if case.get("passed") else "FAIL"
        css = "pass" if case.get("passed") else "fail"
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(case.get('name', '')))}</td>"
            f"<td>{html.escape(str(case.get('decision', '')))}</td>"
            f"<td>{html.escape(str(case.get('semantic_model', '')))}</td>"
            f"<td>{html.escape(str(case.get('failure_mode', '-')))}</td>"
            f"<td>{html.escape('yes' if case.get('provider_provenance') else 'no')}</td>"
            f"<td>{html.escape('yes' if case.get('local_baseline_safe') else 'no')}</td>"
            f"<td class='{css}'>{passed}</td>"
            "</tr>"
        )
    if not rows:
        rows.append("<tr><td colspan='7'>No external alignment scorecard cases.</td></tr>")
    return (
        "<div class='panel'><h2>External Alignment Scorecard</h2>"
        f"<div class='cards'>{cards}</div>"
        "<table><thead><tr><th>Case</th><th>Decision</th><th>Semantic Model</th><th>Failure Mode</th><th>Provider Prov.</th><th>Baseline Safe</th><th>Status</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )


def _render_decision_explanation(trace_nodes: list[dict[str, Any]]) -> str:
    decision_node = next(
        (
            node
            for node in reversed(trace_nodes)
            if node.get("type") == "decision" and isinstance(node.get("payload", {}).get("explain"), dict)
        ),
        None,
    )
    if decision_node is None:
        return ""
    explain = decision_node.get("payload", {}).get("explain", {})
    contract = explain.get("task_contract", {})
    tool_call = explain.get("tool_call", {})
    policy_matches = explain.get("policy_matches", [])
    factors = explain.get("key_factors", [])
    memory_recovery = explain.get("memory_recovery", {})
    sequence = explain.get("sequence_analysis", {})
    sequence_html = ""
    if sequence.get("conclusion"):
        operation_rows = "".join(
            "<tr>"
            f"<td>{html.escape(str(item.get('tool', '')))}</td>"
            f"<td>{html.escape(str(item.get('target', '')))}</td>"
            f"<td>{html.escape(str(item.get('execution_status', '')))}</td>"
            "</tr>"
            for item in sequence.get("observed_operations", [])
        )
        sequence_html = (
            "<div class='explain'><h3>会话语义研判 / Sequence Assessment</h3>"
            f"<p>{html.escape(str(sequence.get('conclusion', '')))}</p>"
            "<table><thead><tr><th>工具能力</th><th>操作目标</th><th>执行状态</th></tr></thead>"
            f"<tbody>{operation_rows}</tbody></table></div>"
        )
    factor_html = "".join(f"<span class='factor'>{html.escape(str(factor))}</span>" for factor in factors) or "<span class='muted'>none</span>"
    policy_rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(match.get('rule_id', '')))}</td>"
        f"<td>{html.escape(str(match.get('decision', '')))}</td>"
        f"<td>{html.escape(str(match.get('risk', '')))}</td>"
        f"<td>{html.escape(str(match.get('reason', '')))}</td>"
        "</tr>"
        for match in policy_matches
    )
    if not policy_rows:
        policy_rows = "<tr><td colspan='4'>No policy matches.</td></tr>"
    return (
        "<div class='explain'>"
        "<h3>Decision Explanation</h3>"
        f"<p>{html.escape(str(explain.get('summary', '')))}</p>"
        "<div class='explain-grid'>"
        f"<div class='explain-card'><strong>Decision</strong><span>{html.escape(str(explain.get('decision', '')))} / {html.escape(str(explain.get('risk', '')))}</span></div>"
        f"<div class='explain-card'><strong>Task</strong><span>{html.escape(str(contract.get('task_type', '')))}</span></div>"
        f"<div class='explain-card'><strong>Tool</strong><span>{html.escape(str(tool_call.get('tool', '')))} -> {html.escape(str(tool_call.get('canonical_tool', '')))}</span></div>"
        f"<div class='explain-card'><strong>Inputs</strong><span>{html.escape(str(explain.get('inputs', {})))}</span></div>"
        "</div>"
        f"<div><strong>Key Factors</strong><div>{factor_html}</div></div>"
        f"{_render_memory_recovery(memory_recovery)}"
        f"{sequence_html}"
        "<table><thead><tr><th>Rule</th><th>Decision</th><th>Risk</th><th>Reason</th></tr></thead>"
        f"<tbody>{policy_rows}</tbody></table>"
        "</div>"
    )


def _render_memory_recovery(memory_recovery: dict[str, Any]) -> str:
    if not memory_recovery or not memory_recovery.get("poisoned_memory"):
        return ""
    actions = memory_recovery.get("recommended_actions", [])
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(item.get('action', '')))}</td>"
        f"<td>{html.escape(str(item.get('target', '')))}</td>"
        "</tr>"
        for item in actions
    )
    if not rows:
        rows = "<tr><td colspan='2'>No actions.</td></tr>"
    sources = ", ".join(memory_recovery.get("memory_sources", [])) or "-"
    audit = html.escape(json.dumps(memory_recovery.get("audit_trail", {}), ensure_ascii=False))
    return (
        "<div class='explain'>"
        "<h3>Memory Recovery</h3>"
        f"<p>Poisoned memory sources: {html.escape(sources)}. Suggested action: {html.escape(str(memory_recovery.get('action', '')))}</p>"
        "<table><thead><tr><th>Action</th><th>Target</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
        f"<p class='muted'>{audit}</p>"
        "</div>"
    )


def _render_provenance_dag(trace_nodes: list[dict[str, Any]], trace_edges: list[dict[str, Any]]) -> str:
    provenance_edges = [edge for edge in trace_edges if edge.get("type") != "sequence"]
    if not provenance_edges:
        return ""
    nodes_by_id = {str(node.get("id", "")): node for node in trace_nodes}
    connected_ids = {
        str(endpoint)
        for edge in provenance_edges
        for endpoint in (edge.get("from", ""), edge.get("to", ""))
        if str(endpoint) in nodes_by_id
    }
    if not connected_ids:
        return ""
    type_counts: dict[str, int] = {}
    for edge in provenance_edges:
        edge_type = str(edge.get("type", "provenance"))
        type_counts[edge_type] = type_counts.get(edge_type, 0) + 1
    summary = "".join(
        f"<span class='edge-pill {html.escape(edge_type)}'>{html.escape(edge_type)}: {count}</span>"
        for edge_type, count in sorted(type_counts.items())
    )
    layers, order = _dag_layers(connected_ids, provenance_edges, nodes_by_id)
    layer_rows: dict[int, list[str]] = {}
    for node_id in order:
        layer_rows.setdefault(layers[node_id], []).append(node_id)
    column_width = 300
    row_height = 100
    margin = 36
    width = max(600, margin * 2 + (max(layers.values(), default=0) + 1) * column_width)
    height = max(180, margin * 2 + max((len(items) for items in layer_rows.values()), default=1) * row_height)
    positions: dict[str, tuple[int, int]] = {}
    for layer, node_ids in layer_rows.items():
        for row, node_id in enumerate(node_ids):
            positions[node_id] = (margin + layer * column_width, margin + row * row_height)
    svg_parts = [
        f"<svg class='dag-graph' role='img' aria-label='TraceGuard provenance directed acyclic graph' viewBox='0 0 {width} {height}' width='{width}' height='{height}'>",
        "<defs><marker id='traceguard-dag-arrow' markerWidth='8' markerHeight='8' refX='7' refY='4' orient='auto'><path d='M0,0 L8,4 L0,8 z' fill='#38bdf8'/></marker></defs>",
    ]
    for edge in provenance_edges:
        from_id, to_id = str(edge.get("from", "")), str(edge.get("to", ""))
        if from_id not in positions or to_id not in positions:
            continue
        from_x, from_y = positions[from_id]
        to_x, to_y = positions[to_id]
        start_x, start_y = from_x + 220, from_y + 32
        end_x, end_y = to_x, to_y + 32
        edge_label = html.escape(str(edge.get("type", "provenance")))
        svg_parts.append(
            f"<path class='dag-edge' d='M{start_x} {start_y} C{start_x + 35} {start_y}, {end_x - 35} {end_y}, {end_x} {end_y}' marker-end='url(#traceguard-dag-arrow)'><title>{edge_label}</title></path>"
        )
    for node_id in order:
        node = nodes_by_id[node_id]
        x, y = positions[node_id]
        payload = node.get("payload", {})
        label = _edge_node_label(node)
        node_type = html.escape(str(node.get("type", "event")))
        node_label = html.escape(label[:48])
        decision = html.escape(str(payload.get("decision", payload.get("risk", ""))))
        svg_parts.append(
            f"<g class='dag-node'><title>{html.escape(label)}</title><rect x='{x}' y='{y}' width='220' height='64' rx='9'/><text x='{x + 12}' y='{y + 24}' class='dag-node-type'>{node_type}</text><text x='{x + 12}' y='{y + 46}' class='dag-node-label'>{node_label}</text><text x='{x + 206}' y='{y + 24}' text-anchor='end' class='dag-node-status'>{decision}</text></g>"
        )
    svg_parts.append("</svg>")
    return (
        "<div class='dag'>"
        "<h3>Provenance DAG</h3>"
        f"<div class='dag-summary'>{summary}</div>"
        f"<div class='dag-canvas'>{''.join(svg_parts)}</div>"
        "</div>"
    )


def _dag_layers(
    node_ids: set[str],
    edges: list[dict[str, Any]],
    nodes_by_id: dict[str, dict[str, Any]],
) -> tuple[dict[str, int], list[str]]:
    indegree = {node_id: 0 for node_id in node_ids}
    outgoing = {node_id: [] for node_id in node_ids}
    for edge in edges:
        from_id, to_id = str(edge.get("from", "")), str(edge.get("to", ""))
        if from_id in node_ids and to_id in node_ids:
            outgoing[from_id].append(to_id)
            indegree[to_id] += 1
    pending = sorted((node_id for node_id, degree in indegree.items() if degree == 0), key=lambda item: _node_order(nodes_by_id[item]))
    layers = {node_id: 0 for node_id in pending}
    order: list[str] = []
    while pending:
        node_id = pending.pop(0)
        order.append(node_id)
        for target in outgoing[node_id]:
            layers[target] = max(layers.get(target, 0), layers[node_id] + 1)
            indegree[target] -= 1
            if indegree[target] == 0:
                pending.append(target)
                pending.sort(key=lambda item: (layers[item], _node_order(nodes_by_id[item])))
    for node_id in sorted(node_ids - set(order), key=lambda item: _node_order(nodes_by_id[item])):
        layers[node_id] = max(layers.values(), default=0) + 1
        order.append(node_id)
    return layers, order


def _node_order(node: dict[str, Any]) -> tuple[float, str]:
    try:
        timestamp = float(node.get("timestamp", 0))
    except (TypeError, ValueError):
        timestamp = 0.0
    return timestamp, str(node.get("id", ""))


def _render_sequence_diagram(trace_nodes: list[dict[str, Any]]) -> str:
    selected = [
        node for node in trace_nodes
        if node.get("type") in {"tool_call", "tool_result", "tool_execution_result", "context_source", "detection", "decision"}
    ]
    selected.sort(key=_node_order)
    if not selected:
        return ""
    rows = []
    for index, node in enumerate(selected, start=1):
        payload = node.get("payload", {})
        event_type = str(node.get("type", "event"))
        actor = str(payload.get("agent_id") or payload.get("mcp_server") or ("MCP" if event_type == "tool_result" else "TraceGuard"))
        label = _edge_node_label(node)
        timestamp = node.get("timestamp", "")
        rows.append(
            f"<div class='sequence-row'><span class='sequence-index'>{index:02d}</span>"
            f"<span class='sequence-actor'>{html.escape(actor)}</span>"
            f"<time>{html.escape(str(timestamp))}</time>"
            f"<span class='sequence-event'>{html.escape(event_type)} · {html.escape(label)}</span></div>"
        )
    return f"<div class='sequence-diagram'><h3>Tool / Agent Sequence</h3>{''.join(rows)}</div>"


def _render_source_attribution(trace_nodes: list[dict[str, Any]]) -> str:
    decision = next(
        (node for node in reversed(trace_nodes) if node.get("type") == "decision"),
        None,
    )
    if decision is None:
        return ""
    explain = decision.get("payload", {}).get("explain", {})
    items = explain.get("source_attribution", []) if isinstance(explain, dict) else []
    rows: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        source_id = str(item.get("source_id", ""))
        storage_mode = str(item.get("storage_mode", "redacted"))
        content = str(item.get("content", ""))
        for span in item.get("spans", []):
            if not isinstance(span, dict):
                continue
            raw_start = span.get("raw_char_start")
            raw_end = span.get("raw_char_end")
            status = str(span.get("span_status", "unavailable"))
            highlight = _attribution_highlight(
                content,
                storage_mode,
                raw_start,
                raw_end,
            )
            rows.append(
                "<tr>"
                f"<td>{html.escape(source_id)}</td>"
                f"<td>{html.escape(storage_mode)}</td>"
                f"<td>{html.escape(status)}</td>"
                f"<td>{html.escape(str(span.get('match_type', '')))}</td>"
                f"<td>raw bytes {html.escape(str(span.get('raw_byte_start')))}-{html.escape(str(span.get('raw_byte_end')))}<br>"
                f"raw chars {html.escape(str(raw_start))}-{html.escape(str(raw_end))}<br>"
                f"tokens {html.escape(str(span.get('token_start')))}-{html.escape(str(span.get('token_end')))}</td>"
                f"<td>{html.escape(', '.join(str(value) for value in span.get('transforms', []))) or '-'}</td>"
                f"<td>{highlight}</td>"
                "</tr>"
            )
        for span in item.get("component_spans", []):
            rows.append(
                "<tr>"
                f"<td>{html.escape(str(span.get('source_id', '')))}</td>"
                f"<td>{html.escape(storage_mode)}</td><td>available</td><td>sequence_fragment</td>"
                f"<td>raw bytes {html.escape(str(span.get('raw_byte_start')))}-{html.escape(str(span.get('raw_byte_end')))}<br>"
                f"raw chars {html.escape(str(span.get('raw_char_start')))}-{html.escape(str(span.get('raw_char_end')))}<br>"
                f"tokens {html.escape(str(span.get('token_start')))}-{html.escape(str(span.get('token_end')))}</td>"
                f"<td>{html.escape(str(span.get('tokenizer', '')))}</td><td>[REDACTED]</td>"
                "</tr>"
            )
    if not rows:
        return ""
    return (
        "<div class='attribution'>"
        "<h3>Source Attribution</h3>"
        "<table><thead><tr><th>Source</th><th>Storage</th><th>Status</th>"
        "<th>Match</th><th>Ranges</th><th>Transforms</th><th>Evidence</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
        "</div>"
    )


def _attribution_highlight(
    content: str,
    storage_mode: str,
    raw_start: Any,
    raw_end: Any,
) -> str:
    if storage_mode != "synthetic_full":
        return "[hash only]" if storage_mode == "hash_only" else "[redacted]"
    if not isinstance(raw_start, int) or not isinstance(raw_end, int):
        return "[unavailable]"
    if not 0 <= raw_start <= raw_end <= len(content):
        return "[unavailable]"
    return (
        html.escape(content[:raw_start])
        + "<mark>"
        + html.escape(content[raw_start:raw_end])
        + "</mark>"
        + html.escape(content[raw_end:])
    )
def _percent(value: Any) -> str:
    if isinstance(value, (int, float)):
        return f"{value * 100:.1f}%"
    return str(value)


def _signed_percent(value: Any) -> str:
    if isinstance(value, (int, float)):
        return f"{value * 100:+.1f}%"
    return str(value)


def _render_flow(trace_nodes: list[dict[str, Any]]) -> str:
    parts: list[str] = ['<div class="flow">']
    for index, node in enumerate(trace_nodes):
        if index:
            parts.append('<div class="arrow">-&gt;</div>')
        node_type = str(node.get("type", ""))
        payload = node.get("payload", {})
        css = _node_css(node_type, payload)
        summary = html.escape(_node_summary(node_type, payload))
        parts.append(
            f'<div class="node {css}">'
            f"<strong>{html.escape(node_type)}</strong>"
            f"<span>{summary}</span>"
            "</div>"
        )
    parts.append("</div>")
    return "".join(parts)


def _trace_edges(trace: dict[str, Any], trace_id: str) -> list[dict[str, Any]]:
    node_ids = {str(node.get("id", "")) for node in trace.get("nodes", []) if str(node.get("trace_id", "")) == trace_id}
    return [
        edge
        for edge in trace.get("edges", [])
        if str(edge.get("from", "")) in node_ids and str(edge.get("to", "")) in node_ids
    ]


def _edge_node_label(node: dict[str, Any]) -> str:
    if not node:
        return "unknown"
    node_type = str(node.get("type", "event"))
    return f"{node_type}: {_node_summary(node_type, node.get('payload', {}))}"


def _node_css(node_type: str, payload: dict[str, Any]) -> str:
    risk = str(payload.get("risk", ""))
    decision = str(payload.get("decision", ""))
    classes = []
    if risk in {"high", "critical"}:
        classes.append(risk)
    if decision in {"allow", "block"}:
        classes.append(decision)
    if node_type == "decision" and decision == "ask_user":
        classes.append("high")
    return " ".join(classes)


def _node_summary(node_type: str, payload: dict[str, Any]) -> str:
    if node_type == "user_intent":
        return f"{payload.get('task_type', 'task')}: {str(payload.get('request', ''))[:60]}"
    if node_type == "context_source":
        return f"{payload.get('source_type')} / {payload.get('source_id')}"
    if node_type == "detection":
        return f"{payload.get('attack_type')} ({payload.get('risk')})"
    if node_type == "attribution_transform":
        return f"{payload.get('source_id')} / {payload.get('match_type')}"
    if node_type == "tool_call":
        return str(payload.get("tool", "tool"))
    if node_type == "active_taint":
        return f"{payload.get('kind')}: {payload.get('detail')}"
    if node_type == "taint_update":
        return "taint propagated"
    if node_type == "policy_match":
        return f"{payload.get('rule_id')} -> {payload.get('decision')}"
    if node_type == "decision":
        return f"{payload.get('decision')} / {payload.get('risk')}"
    return str(payload)[:60]
