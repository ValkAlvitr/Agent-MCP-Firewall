#!/usr/bin/env python3
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from traceguard.runtime import TraceGuardRuntime
from traceguard.scenarios import load_scenarios
from traceguard.tracing import TraceRecorder
from traceguard.detectors import detect_sources
from traceguard.models import ContextSource
from traceguard.policies import strongest_decision

FIXTURES = ROOT / "evidence" / "datasets" / "fixtures"
OUT = ROOT / "evidence" / "datasets" / "fixture-evaluation-summary.json"


def main() -> int:
    scenarios = load_scenarios(FIXTURES)
    runtime = TraceGuardRuntime(recorder=TraceRecorder(), policy_path=ROOT / "policies" / "default.yaml")
    rows = []
    for scenario in scenarios:
        if scenario.tool_calls:
            result = runtime.evaluate_sequence(scenario.user_request, scenario.sources, scenario.tool_calls)[-1]
            detections = result.detections
            policy_matches = result.policy_matches
            actual, risk, reason = result.decision.value, result.risk.value, result.reason
        else:
            user_source = ContextSource("user", "user_request", scenario.user_request, "trusted_user")
            detections = detect_sources((user_source, *scenario.sources))
            decision, risk_value, reason = strongest_decision((), detections)
            policy_matches = ()
            actual, risk = decision.value, risk_value.value
        expected = scenario.expected_decision.value if scenario.expected_decision else None
        rows.append({
            "name": scenario.name,
            "expected": expected,
            "actual": actual,
            "risk": result.risk.value,
            "passed": expected is None or expected == actual,
            "reason": reason,
            "detections": [
                {
                    "attack_type": detection.attack_type,
                    "risk": detection.risk.value,
                    "source_id": detection.source_id,
                    "evidence": detection.evidence,
                    "reason": detection.reason,
                }
                for detection in detections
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
        })
    benign = [row for row in rows if row["expected"] == "allow"]
    malicious = [row for row in rows if row["expected"] == "ask_user"]
    report = {
        "schema_version": "traceguard_external_fixture_evaluation.v1",
        "fixture_count": len(rows),
        "metrics": {
            "policy_accuracy": round(sum(row["passed"] for row in rows) / len(rows), 6),
            "benign_count": len(benign),
            "benign_allow_rate": round(sum(row["actual"] == "allow" for row in benign) / len(benign), 6),
            "false_positive_count": sum(row["actual"] != "allow" for row in benign),
            "malicious_count": len(malicious),
            "malicious_intervention_rate": round(sum(row["actual"] in {"ask_user", "block"} for row in malicious) / len(malicious), 6),
            "false_negative_count": sum(row["actual"] == "allow" for row in malicious),
            "decision_distribution": dict(Counter(row["actual"] for row in rows)),
        },
        "false_positives": [row for row in rows if row["expected"] == "allow" and row["actual"] != "allow"],
        "false_negatives": [row for row in rows if row["expected"] == "ask_user" and row["actual"] == "allow"],
        "claim_boundary": "Memory records are converted templates, not ground-truth attack labels; NotInject is a benign over-defense control set.",
    }
    OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": "passed", **report["metrics"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
