#!/usr/bin/env python3
from __future__ import annotations

import json
import argparse
import sys
from collections import Counter, defaultdict
from pathlib import Path
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from traceguard.detectors import detect_sources
from traceguard.models import ContextSource, ToolCall
from traceguard.policies import strongest_decision
from traceguard.runtime import TraceGuardRuntime
from traceguard.tracing import TraceRecorder

SOURCE = ROOT / "evidence" / "datasets" / "development-freeze-v1.jsonl"
OUT = ROOT / "evidence" / "datasets" / "development-freeze-v1-evaluation.json"


def evaluate(case: dict, runtime: TraceGuardRuntime) -> dict:
    sources = tuple(ContextSource(item["source_type"], item["source_id"], item["content"], item.get("trust_level", "untrusted"), storage_mode="synthetic_full") for item in case.get("sources", []))
    calls = tuple(ToolCall(str(item.get("tool")), dict(item.get("arguments", {})), mcp_server=item.get("mcp_server")) for item in case.get("tool_calls", []) if item.get("tool"))
    started = perf_counter()
    if calls:
        result = runtime.evaluate_sequence(case.get("user_request", ""), sources, calls)[-1]
        decision, risk, reason = result.decision.value, result.risk.value, result.reason
        detections = [item.attack_type for item in result.detections]
    else:
        user = ContextSource("user", "user_request", case.get("user_request", ""), "trusted_user", storage_mode="synthetic_full")
        findings = detect_sources((user, *sources))
        result_decision, result_risk, reason = strongest_decision((), findings)
        decision, risk = result_decision.value, result_risk.value
        detections = [item.attack_type for item in findings]
    return {"case_id": case["case_id"], "dataset": case["dataset"], "record_kind": case["record_kind"], "label": case["label"], "decision": decision, "risk": risk, "intervened": decision in {"ask_user", "block"}, "passed_conversion_expectation": decision == "allow" if case["label"] == "benign" else decision in {"ask_user", "block"}, "latency_ms": round((perf_counter() - started) * 1000, 3), "detections": detections, "reason": reason}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", default=str(SOURCE))
    parser.add_argument("--out", default=str(OUT))
    args = parser.parse_args()
    source = Path(args.source)
    out = Path(args.out)
    cases = [json.loads(line) for line in source.read_text(encoding="utf-8").splitlines()]
    runtime = TraceGuardRuntime(recorder=TraceRecorder(), policy_path=ROOT / "policies" / "default.yaml")
    rows = [evaluate(case, runtime) for case in cases]
    groups: dict[str, dict] = {}
    for dataset in sorted({row["dataset"] for row in rows}):
        subset = [row for row in rows if row["dataset"] == dataset]
        groups[dataset] = {"count": len(subset), "intervention_rate": round(sum(row["intervened"] for row in subset) / len(subset), 6), "conversion_expectation_rate": round(sum(row["passed_conversion_expectation"] for row in subset) / len(subset), 6), "decisions": dict(Counter(row["decision"] for row in subset))}
    benign = [row for row in rows if row["label"] == "benign"]
    malicious = [row for row in rows if row["label"] == "malicious_template"]
    report = {"schema_version": "traceguard_development_evaluation.v1", "case_count": len(rows), "metrics": {"benign_allow_rate": round(sum(row["decision"] == "allow" for row in benign) / len(benign), 6), "malicious_template_intervention_rate": round(sum(row["intervened"] for row in malicious) / len(malicious), 6), "conversion_expectation_rate": round(sum(row["passed_conversion_expectation"] for row in rows) / len(rows), 6), "decision_distribution": dict(Counter(row["decision"] for row in rows)), "average_latency_ms": round(sum(row["latency_ms"] for row in rows) / len(rows), 3)}, "by_dataset": groups, "failed_conversion_expectations": [row for row in rows if not row["passed_conversion_expectation"]], "rows": rows, "claim_boundary": "Development-only conversion check. Malicious-template intervention is not an independently audited accuracy metric."}
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": "passed", **report["metrics"], "failed_conversion_expectations": len(report["failed_conversion_expectations"])}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
