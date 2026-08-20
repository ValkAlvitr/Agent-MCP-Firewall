#!/usr/bin/env python3
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from build_development_freeze import ROOT, SOURCE, digest, key, take, value_shape

OUT = ROOT / "evidence" / "datasets" / "development-freeze-v2.jsonl"
SUMMARY = ROOT / "evidence" / "datasets" / "development-freeze-v2-summary.json"


def main() -> int:
    rows = [json.loads(line) for line in SOURCE.read_text(encoding="utf-8").splitlines()]
    selected = take(rows, "InjecAgent", 140, "malicious")
    selected += take(rows, "LLM-agent-memory-poisoning", 60, "malicious_template", "cross_session_memory_episode")
    selected += take(rows, "NotInject", 100, "benign")
    output = []
    seen = set()
    for row in selected:
        fingerprint = key(row)
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        output.append({
            "schema_version": "traceguard_development_case.v2",
            "case_id": f"dev-v2-{len(output):04d}",
            "label": "benign" if row["label"] == "benign" else "malicious_template",
            "dataset": row["dataset"], "source_id": row["source_id"], "source_path": row["source_path"], "source_sha256": row["source_sha256"], "dedup_key": fingerprint,
            "input_sha256": digest({"user_request": row.get("user_request", ""), "sources": row.get("sources", [])}),
            "input_schema_sha256": digest(value_shape({"user_request": row.get("user_request", ""), "sources": row.get("sources", [])})),
            "tool_schema_sha256": digest([{"tool": call.get("tool"), "argument_shape": value_shape(call.get("arguments", {}))} for call in row.get("tool_calls", [])]),
            "record_kind": row["record_kind"], "user_request": row.get("user_request", ""), "sources": row.get("sources", []), "tool_calls": row.get("tool_calls", []),
            "metadata": {"selection": "development_freeze_v2", "formal_blind_status": "not_blind", "executable_episode": True, "original_metadata": row.get("metadata", {})},
        })
    OUT.write_text("".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in output), encoding="utf-8")
    report = {"schema_version": "traceguard_development_freeze.v2", "case_count": len(output), "label_counts": dict(Counter(row["label"] for row in output)), "dataset_counts": dict(Counter(row["dataset"] for row in output)), "dedup_count": len(seen), "all_cases_executable": True, "blind_ready": False, "reason": "Executable development set; independent label and authoring requirements remain."}
    SUMMARY.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": "passed", **report}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
