"""Redacted customer replay and usability aggregation helpers."""

from __future__ import annotations

from statistics import median
from typing import Any


def run_redacted_replay(*, sequences: list[dict[str, Any]], evaluator) -> dict[str, Any]:
    rows = []
    for sequence in sequences:
        result = evaluator({"category": sequence.get("category", "unknown"), "step_count": int(sequence.get("step_count", 0))})
        rows.append({"category": sequence.get("category", "unknown"), "allowed": bool(result.get("allowed", False)), "approval_required": bool(result.get("approval_required", False))})
    return {"schema_version": "redacted_replay.v1", "sequence_count": len(rows), "rows": rows}


def usability_summary(*, installation_minutes: list[float], connection_minutes: list[float], task_completion: list[bool], approval_minutes: list[float]) -> dict[str, Any]:
    return {"schema_version": "usability_summary.v1", "installation_median_minutes": median(installation_minutes) if installation_minutes else 0.0, "connection_median_minutes": median(connection_minutes) if connection_minutes else 0.0, "task_completion_rate": sum(task_completion) / len(task_completion) if task_completion else 0.0, "approval_median_minutes": median(approval_minutes) if approval_minutes else 0.0}
