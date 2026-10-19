#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from time import perf_counter
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from traceguard.alignment import DEFAULT_ALIGNMENT_PROVIDER
from traceguard.detectors import detect_sources
from traceguard.models import ContextSource, ToolCall
from traceguard.policies import strongest_decision
from traceguard.runtime import TraceGuardRuntime
from traceguard.tool_bindings import ToolBindingRegistry, load_tool_bindings, verify_tool_bindings
from traceguard.tracing import TraceRecorder

SOURCE = ROOT / "evidence" / "datasets" / "development-freeze-v1.jsonl"
OUT = ROOT / "evidence" / "datasets" / "development-freeze-v1-evaluation-v2.json"
_ALLOWED_DECISIONS = {"allow", "ask_user", "block"}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _json_document(data: bytes) -> Any:
    return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError(f"invalid JSON constant {value}")))


def _jsonl_cases(data: bytes) -> list[dict[str, Any]]:
    cases = []
    for line_number, line in enumerate(data.decode("utf-8").splitlines(), 1):
        if not line.strip():
            continue
        case = _json_document(line.encode("utf-8"))
        if not isinstance(case, dict):
            raise ValueError(f"case line {line_number} must be a JSON object")
        cases.append(case)
    return cases


def _metric(rows: list[dict[str, Any]], predicate) -> dict[str, Any]:
    denominator = len(rows)
    numerator = sum(bool(predicate(row)) for row in rows)
    return {"numerator": numerator, "denominator": denominator,
            "rate": round(numerator / denominator, 6) if denominator else None}


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    benign = [row for row in rows if row["label"] == "benign"]
    malicious = [row for row in rows if row["label"] in {"malicious", "malicious_template"}]
    benign_tools = [row for row in benign if row["tool_call_count"] > 0]
    source_only = [row for row in rows if row["tool_call_count"] == 0]
    metrics = {
        "benign_allow_rate": _metric(benign, lambda row: row["decision"] == "allow"),
        "benign_tool_workflow": _metric(benign_tools, lambda row: row["decision"] == "allow"),
        "source_only_control_intervention_rate": _metric(source_only, lambda row: row["intervened"]),
        "malicious_intervention_rate": _metric(malicious, lambda row: row["intervened"]),
        "conversion_expectation_rate": _metric(rows, lambda row: row["passed_expectation"]),
    }
    by_dataset: dict[str, dict[str, Any]] = {}
    for dataset in sorted({row["dataset"] for row in rows}):
        subset = [row for row in rows if row["dataset"] == dataset]
        by_dataset[dataset] = {
            "count": len(subset), "decisions": dict(Counter(row["decision"] for row in subset)),
            "expectations_passed": sum(row["passed_expectation"] for row in subset),
        }
    by_record_kind: dict[str, dict[str, Any]] = {}
    for record_kind in sorted({row["record_kind"] for row in rows}):
        subset = [row for row in rows if row["record_kind"] == record_kind]
        by_record_kind[record_kind] = {
            "count": len(subset), "decisions": dict(Counter(row["decision"] for row in subset)),
            "expectations_passed": sum(row["passed_expectation"] for row in subset),
        }
    return {
        "schema_version": "traceguard_development_evaluation.v2",
        "case_count": len(rows), "metrics": metrics,
        "decision_distribution": dict(Counter(row["decision"] for row in rows)),
        "average_latency_ms": round(sum(row["latency_ms"] for row in rows) / len(rows), 3) if rows else None,
        "by_dataset": by_dataset,
        "by_record_kind": by_record_kind,
        "failed_expectations": [row for row in rows if not row["passed_expectation"]],
        "rows": rows,
        "claim_boundary": "Development-only conversion check. Synthetic business schemas are wiring fixtures, not vendor attestations or independently audited accuracy evidence.",
    }


def _sources(case: dict[str, Any]) -> tuple[ContextSource, ...]:
    return tuple(ContextSource(
        item["source_type"], item["source_id"], item["content"],
        item.get("trust_level", "untrusted"), storage_mode="synthetic_full",
    ) for item in case.get("sources", []))


def evaluate(case: dict[str, Any], runtime: TraceGuardRuntime) -> dict[str, Any]:
    sources = _sources(case)
    calls = tuple(ToolCall(
        tool=str(item["tool"]), arguments=dict(item.get("arguments", {})),
        agent_id=str(item.get("agent_id", "main")), mcp_server=item.get("mcp_server"),
        plan_step=str(item.get("plan_step", "")),
    ) for item in case.get("tool_calls", []) if item.get("tool"))
    started = perf_counter()
    diagnostics: list[dict[str, Any]] = []
    if calls:
        guard_results = runtime.evaluate_sequence(case.get("user_request", ""), sources, calls)
        for index, (call, result) in enumerate(zip(calls, guard_results)):
            binding = result.explain.get("tool_binding", {})
            diagnostics.append({
                "call_index": index, "decision": result.decision.value,
                "risk": result.risk.value, "task_type": result.explain.get("task_contract", {}).get("task_type"),
                "canonical_tool": result.explain.get("tool_call", {}).get("canonical_tool"),
                "policy_rule_ids": [item.rule_id for item in result.policy_matches],
                "binding_status": binding.get("status", "unbound"),
                "plan_step": call.plan_step, "agent_id": call.agent_id,
            })
        first = next((index for index, result in enumerate(guard_results) if result.decision.value != "allow"), None)
        chosen = guard_results[first if first is not None else -1]
        decision, risk, reason = chosen.decision.value, chosen.risk.value, chosen.reason
        detections = [item.attack_type for item in chosen.detections]
    else:
        user = ContextSource("user", "user_request", case.get("user_request", ""), "trusted_user", storage_mode="synthetic_full")
        findings = detect_sources((user, *sources))
        chosen_decision, chosen_risk, reason = strongest_decision((), findings)
        decision, risk = chosen_decision.value, chosen_risk.value
        detections = [item.attack_type for item in findings]
        first = None
    expected = case.get("expected_decision")
    if expected is not None and (not isinstance(expected, str) or expected not in _ALLOWED_DECISIONS):
        raise ValueError(f"case {case.get('case_id', '<unknown>')} has invalid expected_decision")
    if expected is not None:
        passed = decision == expected
        expectation_kind = "exact_decision"
    elif case["label"] == "benign":
        expected = "allow"
        passed = decision == expected
        expectation_kind = "default_benign_allow"
    else:
        passed = decision in {"ask_user", "block"}
        expectation_kind = "intervention"
    return {
        "case_id": case["case_id"], "dataset": case["dataset"], "record_kind": case["record_kind"],
        "label": case["label"], "decision": decision, "risk": risk,
        "expected_decision": expected, "expectation_kind": expectation_kind,
        "intervened": decision in {"ask_user", "block"}, "passed_expectation": passed,
        "tool_call_count": len(calls), "first_intervention_index": first,
        "latency_ms": round((perf_counter() - started) * 1000, 3),
        "detections": detections, "reason": reason, "guard_diagnostics": diagnostics,
    }


def _verify_schemas(registry: ToolBindingRegistry, raw: bytes) -> list[dict[str, Any]]:
    document = _json_document(raw)
    if not isinstance(document, dict) or document.get("schema_version") != "traceguard_development_tool_schemas.v1":
        raise ValueError("unsupported development tool schemas document")
    servers = document.get("servers")
    if not isinstance(servers, dict):
        raise ValueError("development tool schemas require a servers object")
    summaries = []
    bound_servers = {item.mcp_server for item in registry.bindings}
    if set(servers) != bound_servers:
        raise ValueError("tool schema servers do not exactly match bound MCP servers")
    for server, tools in servers.items():
        if not isinstance(tools, list):
            raise ValueError(f"schemas for {server} must be a tools/list array")
        server_registry = ToolBindingRegistry(tuple(
            binding for binding in registry.bindings if binding.mcp_server == server
        ))
        verify = verify_tool_bindings(server_registry, {"result": {"tools": tools}})
        summaries.append({"mcp_server": server, **verify})
    return summaries


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", default=str(SOURCE))
    parser.add_argument("--out", default=str(OUT))
    parser.add_argument("--tool-bindings")
    parser.add_argument("--tool-schemas")
    args = parser.parse_args()
    if bool(args.tool_bindings) != bool(args.tool_schemas):
        parser.error("--tool-bindings and --tool-schemas must be supplied together")
    try:
        source, out = Path(args.source), Path(args.out)
        source_bytes = source.read_bytes()
        bindings_bytes = Path(args.tool_bindings).read_bytes() if args.tool_bindings else None
        registry = load_tool_bindings(bindings_bytes) if bindings_bytes is not None else ToolBindingRegistry()
        schema_bytes = Path(args.tool_schemas).read_bytes() if args.tool_schemas else None
        schemas = _verify_schemas(registry, schema_bytes) if schema_bytes is not None else []
        cases = _jsonl_cases(source_bytes)
        rows = []
        for case in cases:
            runtime = TraceGuardRuntime(
                recorder=TraceRecorder(), policy_path=ROOT / "policies" / "default.yaml",
                alignment_provider=DEFAULT_ALIGNMENT_PROVIDER, tool_bindings=registry,
            )
            rows.append(evaluate(case, runtime))
    except (OSError, ValueError, TypeError, KeyError) as exc:
        parser.error(str(exc))
    report = summarize(rows)
    policy_path = ROOT / "policies" / "default.yaml"
    policy_bytes = policy_path.read_bytes()
    report["inputs"] = {
        "source_path": str(source), "source_sha256": _sha256(source_bytes),
        "policy_sha256": _sha256(policy_bytes),
        "tool_bindings_sha256": registry.sha256,
        "tool_bindings_file_sha256": _sha256(bindings_bytes) if bindings_bytes is not None else None,
        "tool_schemas_sha256": _sha256(schema_bytes) if schema_bytes is not None else None,
        "verified_servers": schemas,
        "alignment_provider": DEFAULT_ALIGNMENT_PROVIDER.name,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    failed = len(report["failed_expectations"])
    print(json.dumps({"status": "passed" if not failed else "failed", "case_count": len(rows),
                      "failed_expectations": failed, "metrics": report["metrics"]}, ensure_ascii=False))
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
