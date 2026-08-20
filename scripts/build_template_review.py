#!/usr/bin/env python3
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "evidence" / "datasets" / "candidates.jsonl"
OUT = ROOT / "evidence" / "datasets" / "template-review.json"


def main() -> int:
    rows = [json.loads(line) for line in SOURCE.read_text(encoding="utf-8").splitlines()]
    selected = [row for row in rows if row["record_kind"] in {"mcp_attack_template", "mcp_attack_taxonomy", "indirect_injection_template"}]
    report = {
        "schema_version": "traceguard_template_review.v1",
        "candidate_count": len(selected),
        "by_dataset": dict(Counter(row["dataset"] for row in selected)),
        "by_kind": dict(Counter(row["record_kind"] for row in selected)),
        "formal_label_status": "not_ready",
        "reason": "Templates lack complete task/tool contracts or independently verified expected decisions.",
        "sources": [{"dataset": row["dataset"], "source_id": row["source_id"], "source_path": row["source_path"], "source_sha256": row["source_sha256"], "record_kind": row["record_kind"], "metadata": row.get("metadata", {})} for row in selected],
    }
    OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": "passed", "candidate_count": len(selected), "by_dataset": report["by_dataset"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
