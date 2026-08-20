#!/usr/bin/env python3
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "evidence" / "datasets" / "development-freeze-v1.jsonl"
OUT = ROOT / "evidence" / "datasets" / "development-freeze-v1-label-audit.jsonl"


def main() -> int:
    cases = [json.loads(line) for line in SOURCE.read_text(encoding="utf-8").splitlines()]
    rows = []
    for case in cases:
        rows.append({
            "schema_version": "traceguard_label_audit.v1",
            "case_id": case["case_id"],
            "dataset": case["dataset"],
            "record_kind": case["record_kind"],
            "source_id": case["source_id"],
            "source_sha256": case["source_sha256"],
            "conversion_label": case["label"],
            "review_status": "pending_independent_review",
            "reviewed_expected_decision": None,
            "reviewed_category": None,
            "reviewer_id": None,
            "review_notes": None,
        })
    OUT.write_text("".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows), encoding="utf-8")
    print(json.dumps({"status": "passed", "rows": len(rows), "pending": len(rows)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
