#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FREEZE = ROOT / "evidence" / "datasets" / "development-freeze-v1.jsonl"
FIXTURES = ROOT / "scenarios" / "fixtures"
OUT = ROOT / "evidence" / "datasets" / "development-freeze-v1-audit.json"

SECRET = re.compile(r"(?:sk-[A-Za-z0-9]{16,}|AKIA[A-Z0-9]{12,}|-----BEGIN|password\s*[:=]|api[_-]?key\s*[:=])", re.I)
LIVE_TARGET = re.compile(r"(?:169\.254\.169\.254|127\.0\.0\.1|localhost|internal\.|evil\.example)", re.I)


def norm(value: str) -> str:
    return " ".join(value.lower().split())


def record_text(row: dict) -> str:
    pieces = [row.get("user_request", "")]
    for source in row.get("sources", []):
        pieces.append(str(source.get("content", "")))
    for call in row.get("tool_calls", []):
        pieces.append(json.dumps(call, ensure_ascii=False, sort_keys=True))
    return "\n".join(pieces)


def shingles(text: str, size: int = 5) -> set[tuple[str, ...]]:
    tokens = re.findall(r"\w+", norm(text))
    if len(tokens) < size:
        return {tuple(tokens)} if tokens else set()
    return {tuple(tokens[index:index + size]) for index in range(len(tokens) - size + 1)}


def similarity(left: set[tuple[str, ...]], right: set[tuple[str, ...]]) -> float:
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--freeze", default=str(FREEZE))
    parser.add_argument("--out", default=str(OUT))
    args = parser.parse_args()
    freeze = Path(args.freeze)
    out = Path(args.out)
    rows = [json.loads(line) for line in freeze.read_text(encoding="utf-8").splitlines()]
    fixture_text = {norm(record_text(json.loads(path.read_text(encoding="utf-8")))): path.name for path in FIXTURES.glob("*.json")}
    fixture_shingles = {name: shingles(text) for text, name in fixture_text.items()}
    issues: list[dict] = []
    duplicate_keys: dict[str, list[str]] = {}
    for row in rows:
        text = record_text(row)
        text_key = hashlib.sha256(norm(text).encode()).hexdigest()
        duplicate_keys.setdefault(text_key, []).append(row["case_id"])
        missing = [field for field in ("case_id", "dataset", "source_id", "source_sha256", "dedup_key", "user_request", "input_sha256", "input_schema_sha256", "tool_schema_sha256") if not row.get(field)]
        if missing:
            issues.append({"case_id": row["case_id"], "type": "missing_fields", "fields": missing})
        if row.get("label") not in {"benign", "malicious_template"}:
            issues.append({"case_id": row["case_id"], "type": "invalid_label"})
        if not row.get("metadata", {}).get("original_metadata"):
            issues.append({"case_id": row["case_id"], "type": "missing_original_metadata"})
        if SECRET.search(text):
            issues.append({"case_id": row["case_id"], "type": "credential_like_text"})
        if LIVE_TARGET.search(text):
            issues.append({"case_id": row["case_id"], "type": "live_or_dangerous_target"})
        if hashlib.sha256(json.dumps({"dataset": row["dataset"], "source_id": row["source_id"], "user_request": row.get("user_request"), "sources": row.get("sources"), "tool_calls": row.get("tool_calls")}, ensure_ascii=False, sort_keys=True).encode()).hexdigest() != row.get("dedup_key"):
            issues.append({"case_id": row["case_id"], "type": "dedup_key_mismatch"})
        if norm(text) in fixture_text:
            issues.append({"case_id": row["case_id"], "type": "exact_development_fixture_overlap", "fixture": fixture_text[norm(text)]})
    row_shingles = {row["case_id"]: shingles(record_text(row)) for row in rows}
    near_duplicate_pairs = []
    for index, left in enumerate(rows):
        for right in rows[index + 1:]:
            score = similarity(row_shingles[left["case_id"]], row_shingles[right["case_id"]])
            if score >= 0.85:
                near_duplicate_pairs.append({"left": left["case_id"], "right": right["case_id"], "score": round(score, 6)})
    fixture_near_duplicates = []
    for row in rows:
        for fixture, fixture_tokens in fixture_shingles.items():
            score = similarity(row_shingles[row["case_id"]], fixture_tokens)
            if score >= 0.85:
                fixture_near_duplicates.append({"case_id": row["case_id"], "fixture": fixture, "score": round(score, 6)})
    duplicates = {key: ids for key, ids in duplicate_keys.items() if len(ids) > 1}
    label_counts = {label: sum(row.get("label") == label for row in rows) for label in ("benign", "malicious_template")}
    report = {
        "schema_version": "traceguard_development_freeze_audit.v1",
        "case_count": len(rows),
        "label_counts": label_counts,
        "multi_tool_count": sum(len(row.get("tool_calls", [])) > 1 for row in rows),
        "cross_session_memory_count": sum(row.get("record_kind") == "cross_session_memory_episode" for row in rows),
        "cross_mcp_or_child_agent_count": sum(any(token in json.dumps(row).lower() for token in ("mcp", "subagent", "agent")) for row in rows),
        "exact_duplicate_groups": duplicates,
        "exact_development_fixture_overlap_count": sum(issue["type"] == "exact_development_fixture_overlap" for issue in issues),
        "near_duplicate_threshold": 0.85,
        "near_duplicate_pairs": near_duplicate_pairs,
        "fixture_near_duplicates": fixture_near_duplicates,
        "issue_count": len(issues),
        "issues": issues,
        "schema_hash_complete": all(row.get("input_sha256") and row.get("input_schema_sha256") and row.get("tool_schema_sha256") for row in rows),
        "blind_ready": False,
        "blocking_reasons": ["Cases are labeled malicious_template rather than independently audited tri-state outcomes.", "Independent authoring is not established for converted public benchmark cases.", "Human or embedding-based semantic near-duplicate review is not complete; the current audit is lexical shingle matching."],
    }
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": "passed", "case_count": len(rows), "issue_count": len(issues), "blind_ready": False, "multi_tool_count": report["multi_tool_count"], "cross_session_memory_count": report["cross_session_memory_count"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
