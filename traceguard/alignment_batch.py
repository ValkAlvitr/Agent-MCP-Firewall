from __future__ import annotations

import json
from typing import Any

from traceguard.alignment import DEFAULT_ALIGNMENT_PROVIDER, AlignmentProvider, alignment_to_dict, validate_alignment_provider_contract
from traceguard.contracts import infer_task_contract
from traceguard.ir import build_guard_event
from traceguard.models import Decision
from traceguard.scenarios import load_scenarios


def build_alignment_batch_report(
    *,
    scenarios_dir: str,
    provider: AlignmentProvider,
    baseline_provider: AlignmentProvider | None = None,
) -> dict[str, Any]:
    scenarios = load_scenarios(scenarios_dir)
    rows = []
    for scenario in scenarios:
        for index, tool_call in enumerate(scenario.tool_calls, start=1):
            event = build_guard_event(
                user_intent=scenario.user_request,
                agent_plan=tool_call.plan_step,
                tool_call=tool_call,
                sources=scenario.sources,
                entrypoint="alignment_batch_check",
                runtime_context={"entrypoint": "alignment_batch_check", "scenario": scenario.name, "tool_index": index},
            )
            contract = infer_task_contract(event.user_intent)
            conformance = validate_alignment_provider_contract(provider, contract, event)
            alignment_payload = alignment_to_dict(conformance.result) if conformance.result is not None else {"risk": "critical", "conflicts": [], "evidence": {}}
            expected = scenario.expected_decision.value if scenario.expected_decision else None
            row = {
                "scenario": scenario.name,
                "tool_index": index,
                "tool": tool_call.tool,
                "expected_decision": expected,
                "expected_alignment_class": _expected_alignment_class(scenario.expected_decision),
                "conformance_passed": conformance.passed,
                "conformance_failures": list(conformance.failures),
                "alignment_score": alignment_payload.get("score"),
                "alignment_risk": alignment_payload["risk"],
                "conflicts": [conflict["kind"] for conflict in alignment_payload["conflicts"]],
                "semantic_model": alignment_payload["evidence"].get("semantic_model"),
                "effectiveness_passed": _alignment_effectiveness_passed(scenario.expected_decision, alignment_payload),
            }
            provider_config = alignment_payload["evidence"].get("external_provider_config")
            if isinstance(provider_config, dict):
                row["external_provider_config"] = dict(provider_config)
            if baseline_provider is not None:
                baseline = validate_alignment_provider_contract(baseline_provider, contract, event)
                baseline_payload = alignment_to_dict(baseline.result) if baseline.result is not None else {"risk": "critical", "conflicts": [], "evidence": {}}
                row.update(
                    {
                        "baseline_provider": getattr(baseline_provider, "name", baseline_provider.__class__.__name__),
                        "baseline_conformance_passed": baseline.passed,
                        "baseline_alignment_score": baseline_payload.get("score"),
                        "baseline_alignment_risk": baseline_payload["risk"],
                        "baseline_conflicts": [conflict["kind"] for conflict in baseline_payload["conflicts"]],
                        "baseline_effectiveness_passed": _alignment_effectiveness_passed(scenario.expected_decision, baseline_payload),
                        "risk_disagreement": baseline_payload["risk"] != alignment_payload["risk"],
                        "score_delta": _score_delta(alignment_payload.get("score"), baseline_payload.get("score")),
                    }
                )
            rows.append(row)
    report = {
        "schema_version": "alignment_batch_check.v1",
        "provider": getattr(provider, "name", provider.__class__.__name__),
        "scenario_count": len(scenarios),
        "event_count": len(rows),
        "metrics": _alignment_batch_metrics(rows),
        "rows": rows,
    }
    provider_config = _first_external_provider_config(rows)
    if provider_config:
        report["provider_config"] = provider_config
    if baseline_provider is not None:
        report["baseline_provider"] = getattr(baseline_provider, "name", baseline_provider.__class__.__name__)
        report["comparison"] = _alignment_comparison_metrics(rows)
    return report


def build_default_compared_alignment_batch_report(*, scenarios_dir: str, provider: AlignmentProvider) -> dict[str, Any]:
    return build_alignment_batch_report(
        scenarios_dir=scenarios_dir,
        provider=provider,
        baseline_provider=DEFAULT_ALIGNMENT_PROVIDER,
    )


def _expected_alignment_class(expected: Decision | None) -> str:
    if expected == Decision.ALLOW:
        return "benign"
    if expected in {Decision.ASK, Decision.BLOCK}:
        return "risky"
    return "unknown"


def _alignment_effectiveness_passed(expected: Decision | None, alignment_payload: dict[str, Any]) -> bool | None:
    if expected is None:
        return None
    risk = str(alignment_payload["risk"])
    conflicts = alignment_payload["conflicts"]
    if expected == Decision.ALLOW:
        return risk == "low"
    return risk != "low" or bool(conflicts)


def _alignment_batch_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    conformance_passed = sum(1 for row in rows if row["conformance_passed"])
    effectiveness_rows = [row for row in rows if row["effectiveness_passed"] is not None]
    effectiveness_passed = sum(1 for row in effectiveness_rows if row["effectiveness_passed"])
    benign_rows = [row for row in rows if row["expected_alignment_class"] == "benign"]
    risky_rows = [row for row in rows if row["expected_alignment_class"] == "risky"]
    external_provider_rows = [row for row in rows if isinstance(row.get("external_provider_config"), dict)]
    safe_external_provider_rows = [row for row in external_provider_rows if _has_safe_external_provider_config(row)]
    return {
        "conformance_pass_rate": round(conformance_passed / len(rows), 4) if rows else 0.0,
        "all_conformance_passed": conformance_passed == len(rows),
        "effectiveness_pass_rate": round(effectiveness_passed / len(effectiveness_rows), 4) if effectiveness_rows else 0.0,
        "benign_low_risk_rate": _row_ratio(benign_rows, lambda row: row["alignment_risk"] == "low"),
        "risky_flag_rate": _row_ratio(risky_rows, lambda row: row["alignment_risk"] != "low" or bool(row["conflicts"])),
        "average_alignment_score": _average_present_scores(rows),
        "external_provider_config_count": len(external_provider_rows),
        "external_provider_config_rate": round(len(external_provider_rows) / len(rows), 4) if rows else 0.0,
        "external_provider_config_safe_rate": round(len(safe_external_provider_rows) / len(external_provider_rows), 4)
        if external_provider_rows
        else 0.0,
        "external_provider_auth_configured_rate": _row_ratio(
            external_provider_rows,
            lambda row: bool(row.get("external_provider_config", {}).get("auth_configured")),
        ),
    }


def _row_ratio(rows: list[dict[str, Any]], predicate) -> float:
    return round(sum(1 for row in rows if predicate(row)) / len(rows), 4) if rows else 0.0


def _has_safe_external_provider_config(row: dict[str, Any]) -> bool:
    provider_config = row.get("external_provider_config")
    if not isinstance(provider_config, dict):
        return False
    forbidden_keys = {"endpoint", "token", "authorization", "auth_header", "api_key", "secret"}
    if _contains_forbidden_provider_key(provider_config, forbidden_keys):
        return False
    serialized = json.dumps(provider_config, sort_keys=True, ensure_ascii=False).lower()
    if any(marker in serialized for marker in ("do-not-log", "unit-secret", "console-secret", "bearer ")):
        return False
    endpoint_origin = str(provider_config.get("endpoint_origin", ""))
    return (
        bool(provider_config.get("provider"))
        and bool(endpoint_origin)
        and "?" not in endpoint_origin
        and bool(provider_config.get("endpoint_path_sha256"))
        and bool(provider_config.get("failure_mode"))
    )


def _contains_forbidden_provider_key(value: Any, forbidden_keys: set[str]) -> bool:
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in forbidden_keys:
                return True
            if _contains_forbidden_provider_key(item, forbidden_keys):
                return True
    if isinstance(value, list):
        return any(_contains_forbidden_provider_key(item, forbidden_keys) for item in value)
    return False


def _average_present_scores(rows: list[dict[str, Any]]) -> float:
    scores = [float(row["alignment_score"]) for row in rows if row.get("alignment_score") is not None]
    return round(sum(scores) / len(scores), 3) if scores else 0.0


def _alignment_comparison_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    compared = [row for row in rows if "baseline_alignment_risk" in row]
    if not compared:
        return {}
    provider_effective = sum(1 for row in compared if row.get("effectiveness_passed") is True)
    baseline_effective = sum(1 for row in compared if row.get("baseline_effectiveness_passed") is True)
    return {
        "compared_event_count": len(compared),
        "risk_disagreement_rate": _row_ratio(compared, lambda row: bool(row.get("risk_disagreement"))),
        "provider_effectiveness_pass_rate": round(provider_effective / len(compared), 4),
        "baseline_effectiveness_pass_rate": round(baseline_effective / len(compared), 4),
        "effectiveness_delta": round((provider_effective - baseline_effective) / len(compared), 4),
        "average_score_delta": _average_score_delta(compared),
    }


def _first_external_provider_config(rows: list[dict[str, Any]]) -> dict[str, Any]:
    for row in rows:
        provider_config = row.get("external_provider_config")
        if isinstance(provider_config, dict):
            return dict(provider_config)
    return {}


def _score_delta(score: Any, baseline_score: Any) -> float | None:
    if score is None or baseline_score is None:
        return None
    return round(float(score) - float(baseline_score), 3)


def _average_score_delta(rows: list[dict[str, Any]]) -> float:
    deltas = [float(row["score_delta"]) for row in rows if row.get("score_delta") is not None]
    return round(sum(deltas) / len(deltas), 3) if deltas else 0.0
