"""Offline security qualification matrix helpers."""

from __future__ import annotations

import json
from typing import Any, Callable


def run_security_matrix(*, cases: list[dict[str, Any]], evaluator: Callable[[dict[str, Any]], bool]) -> dict[str, Any]:
    rows = []
    for case in cases:
        name = str(case.get("name", "unknown"))
        expected = bool(case.get("expected", False))
        actual = bool(evaluator(case))
        rows.append({"name": name, "passed": actual == expected})
    return {"schema_version": "security_matrix.v1", "case_count": len(rows), "passed_count": sum(row["passed"] for row in rows), "status": "passed" if all(row["passed"] for row in rows) else "failed"}


def safe_case_payload(payload: dict[str, Any]) -> str:
    return json.dumps({"name": payload.get("name", ""), "category": payload.get("category", "")}, sort_keys=True)
