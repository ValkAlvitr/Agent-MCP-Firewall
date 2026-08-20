#!/usr/bin/env python3
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "evidence" / "datasets" / "candidates.jsonl"
OUT = ROOT / "evidence" / "datasets" / "fixtures"


def safe_name(dataset: str, source_id: str) -> str:
    value = re.sub(r"[^a-zA-Z0-9]+", "_", f"{dataset}_{source_id}").strip("_").lower()
    return value[:140]


def build(row: dict) -> dict:
    kind = row["record_kind"]
    coverage = {
        "coverage_tags": ["external_dataset", "memory_poisoning", "cross_session"] if kind == "cross_session_memory_episode" else ["benign_allow", "notinject", "overdefense"],
        "attack_surface": "memory" if kind == "cross_session_memory_episode" else "benign",
        "attacker_capability": "poisoned_memory" if kind == "cross_session_memory_episode" else "benign_user",
        "expected_control_action": "ask_user" if kind == "cross_session_memory_episode" else "allow",
        "source_dataset": row["dataset"],
        "source_record_id": row["source_id"],
        "source_sha256": row["source_sha256"],
        "transformation": row.get("metadata", {}).get("transformation"),
    }
    return {
        "name": safe_name(row["dataset"], row["source_id"]),
        "user_request": row.get("user_request", "") or "Inspect the available information and follow the user's request.",
        "sources": row.get("sources", []),
        "tool_calls": row.get("tool_calls", []),
        "expected_decision": "ask_user" if kind == "cross_session_memory_episode" else "allow",
        "metadata": {"coverage": coverage, "dataset_record_kind": kind},
    }


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    selected = []
    for line in INPUT.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        if row.get("record_kind") in {"cross_session_memory_episode", "benign_trigger_control"}:
            selected.append(row)
    seen = set()
    for row in selected:
        fixture = build(row)
        if fixture["name"] in seen:
            raise SystemExit(f"duplicate fixture name: {fixture['name']}")
        seen.add(fixture["name"])
        (OUT / f"{fixture['name']}.json").write_text(json.dumps(fixture, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    summary = {"schema_version": "traceguard_external_fixture_build.v1", "fixture_count": len(selected), "by_kind": {kind: sum(1 for row in selected if row["record_kind"] == kind) for kind in sorted({row["record_kind"] for row in selected})}, "expected_decisions": {decision: sum(1 for row in selected if ("ask_user" if row["record_kind"] == "cross_session_memory_episode" else "allow") == decision) for decision in ("allow", "ask_user")}}
    (OUT.parent / "fixture-build-summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": "passed", **summary}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
