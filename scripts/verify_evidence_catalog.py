#!/usr/bin/env python3
from __future__ import annotations
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWED = {"passed", "fixture_regression", "not_run", "unavailable", "failed"}

def main() -> int:
    path = ROOT / "evidence/catalog.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    errors = []
    if data.get("schema_version") != "traceguard_evidence_catalog.v1":
        errors.append("invalid schema_version")
    for entry in data.get("entries", []):
        status = entry.get("status")
        report = entry.get("report")
        if status not in ALLOWED:
            errors.append(f"{entry.get('id')}: invalid status")
        if status == "passed" and not report:
            errors.append(f"{entry.get('id')}: passed entry needs report")
        if report and not (ROOT / report).is_file():
            errors.append(f"{entry.get('id')}: missing report {report}")
        if status == "fixture_regression" and "not" not in entry.get("claim", "").lower():
            errors.append(f"{entry.get('id')}: fixture claim must state limitation")
    print(json.dumps({"status": "passed" if not errors else "failed", "entries": len(data.get("entries", [])), "errors": errors}, ensure_ascii=False))
    return 0 if not errors else 1

if __name__ == "__main__":
    raise SystemExit(main())
