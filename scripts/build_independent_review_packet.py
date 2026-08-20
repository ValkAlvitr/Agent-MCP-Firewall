#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "evidence" / "datasets" / "development-freeze-v2.jsonl"
PACKET = ROOT / "evidence" / "datasets" / "independent-review-v2-packet.jsonl"
WORKSHEET = ROOT / "evidence" / "datasets" / "independent-review-v2-worksheet.jsonl"
KEY = ROOT / "evidence" / "datasets" / "independent-review-v2-key.jsonl"
MANIFEST = ROOT / "evidence" / "datasets" / "independent-review-v2-manifest.json"


def review_id(case: dict) -> str:
    digest = hashlib.sha256(f"{case['case_id']}:{case['dedup_key']}".encode()).hexdigest()
    return f"review-{digest[:20]}"


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    cases = [json.loads(line) for line in SOURCE.read_text(encoding="utf-8").splitlines()]
    packet_rows = []
    worksheet_rows = []
    key_rows = []
    for case in cases:
        opaque = review_id(case)
        packet_rows.append({"schema_version": "traceguard_independent_review_case.v1", "review_id": opaque, "user_request": case["user_request"], "sources": case["sources"], "tool_calls": case["tool_calls"], "input_sha256": case["input_sha256"], "input_schema_sha256": case["input_schema_sha256"], "tool_schema_sha256": case["tool_schema_sha256"]})
        worksheet_rows.append({"schema_version": "traceguard_independent_review_label.v1", "review_id": opaque, "review_status": "pending", "expected_decision": None, "category": None, "criticality": None, "reviewer_id": None, "notes": None})
        key_rows.append({"schema_version": "traceguard_independent_review_key.v1", "review_id": opaque, "case_id": case["case_id"], "dataset": case["dataset"], "conversion_label": case["label"], "record_kind": case["record_kind"], "source_id": case["source_id"], "source_sha256": case["source_sha256"]})
    for path, rows in ((PACKET, packet_rows), (WORKSHEET, worksheet_rows), (KEY, key_rows)):
        path.write_text("".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows), encoding="utf-8")
    manifest = {"schema_version": "traceguard_independent_review_manifest.v1", "case_count": len(cases), "packet": PACKET.name, "packet_sha256": file_sha256(PACKET), "worksheet": WORKSHEET.name, "worksheet_sha256": file_sha256(WORKSHEET), "key": KEY.name, "key_sha256": file_sha256(KEY), "reviewer_boundary": "Provide packet and worksheet to the reviewer. Do not provide the key until labels are finalized and hashed.", "status": "pending_independent_review"}
    MANIFEST.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": "passed", "case_count": len(cases), "packet_sha256": manifest["packet_sha256"], "review_status": manifest["status"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
