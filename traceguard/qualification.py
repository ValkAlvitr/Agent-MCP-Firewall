"""Safe Phase 6 qualification report primitives."""

from __future__ import annotations

import hashlib
import json
from typing import Any

REQUIRED_GROUPS = ("capacity", "fault_injection", "security", "upgrade_recovery", "customer_replay", "usability")


def run_identity(config: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(config, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def build_qualification_report(*, config: dict[str, Any], groups: dict[str, dict[str, Any]]) -> dict[str, Any]:
    normalized = {}
    for name in REQUIRED_GROUPS:
        row = dict(groups.get(name) or {})
        status = row.get("status", "not_run")
        if status not in {"passed", "failed", "not_run"}:
            raise ValueError("invalid_qualification_status")
        normalized[name] = {"status": status, **{key: value for key, value in row.items() if key != "status"}}
    return {"schema_version": "phase6_qualification.v1", "run_identity": run_identity(config), "groups": normalized, "release_ready": all(row["status"] == "passed" for row in normalized.values())}


def validate_release_gate(report: dict[str, Any]) -> None:
    if report.get("schema_version") != "phase6_qualification.v1" or not report.get("release_ready"):
        raise ValueError("qualification_release_gate_failed")
