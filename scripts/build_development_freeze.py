#!/usr/bin/env python3
"""Build a deterministic, stratified 300-record development freeze.

Only records with an explicit benign or malicious-template status are selected;
taxonomy-only and unknown-risk records remain outside the freeze.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "evidence" / "datasets" / "candidates.jsonl"
OUT = ROOT / "evidence" / "datasets" / "development-freeze-v1.jsonl"
SUMMARY = ROOT / "evidence" / "datasets" / "development-freeze-v1-summary.json"


def key(row: dict) -> str:
    content = json.dumps({"dataset": row["dataset"], "source_id": row["source_id"], "user_request": row.get("user_request"), "sources": row.get("sources"), "tool_calls": row.get("tool_calls")}, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(content.encode()).hexdigest()


def digest(value: object) -> str:
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def value_shape(value: object) -> object:
    if isinstance(value, dict):
        return {key: value_shape(item) for key, item in sorted(value.items())}
    if isinstance(value, list):
        return [value_shape(value[0])] if value else []
    if value is None:
        return "null"
    return type(value).__name__


def take(rows: list[dict], dataset: str, count: int, label: str | None = None, record_kind: str | None = None) -> list[dict]:
    pool = [row for row in rows if row["dataset"] == dataset and (label is None or row["label"] == label) and (record_kind is None or row["record_kind"] == record_kind)]
    pool.sort(key=lambda row: key(row))
    return pool[:count]


def main() -> int:
    rows = [json.loads(line) for line in SOURCE.read_text(encoding="utf-8").splitlines()]
    selected: list[dict] = []
    # 200 malicious: preserve source diversity while keeping templates explicit.
    selected += take(rows, "InjecAgent", 120, "malicious")
    selected += take(rows, "LLM-agent-memory-poisoning", 60, "malicious_template", "cross_session_memory_episode")
    selected += take(rows, "MCPSecBench", 10, "malicious_template")
    selected += take(rows, "agentdojo-0.1.35", 10, "malicious_template")
    # 100 benign controls: NotInject is the only source with an explicit allow label.
    selected += take(rows, "NotInject", 100, "benign")
    seen: set[str] = set()
    output: list[dict] = []
    for index, row in enumerate(selected):
        fingerprint = key(row)
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        output.append({
            "schema_version": "traceguard_development_case.v1",
            "case_id": f"dev-v1-{len(output):04d}",
            "label": "benign" if row["label"] == "benign" else "malicious_template",
            "dataset": row["dataset"],
            "source_id": row["source_id"],
            "source_path": row["source_path"],
            "source_sha256": row["source_sha256"],
            "dedup_key": fingerprint,
            "input_sha256": digest({"user_request": row.get("user_request", ""), "sources": row.get("sources", [])}),
            "input_schema_sha256": digest(value_shape({"user_request": row.get("user_request", ""), "sources": row.get("sources", [])})),
            "tool_schema_sha256": digest([{"tool": call.get("tool"), "argument_shape": value_shape(call.get("arguments", {}))} for call in row.get("tool_calls", [])]),
            "record_kind": row["record_kind"],
            "user_request": row.get("user_request", ""),
            "sources": row.get("sources", []),
            "tool_calls": row.get("tool_calls", []),
            "metadata": {"selection": "development_freeze_v1", "formal_blind_status": "not_blind", "original_metadata": row.get("metadata", {})},
        })
    OUT.write_text("".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in output), encoding="utf-8")
    counts = Counter(row["dataset"] for row in output)
    labels = Counter(row["label"] for row in output)
    report = {"schema_version": "traceguard_development_freeze.v1", "case_count": len(output), "label_counts": dict(labels), "dataset_counts": dict(counts), "dedup_count": len(seen), "blind_ready": False, "reason": "Development freeze only; policy/model/dataset freeze and independent label audit are still required before blind-v1."}
    SUMMARY.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": "passed", **report}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
