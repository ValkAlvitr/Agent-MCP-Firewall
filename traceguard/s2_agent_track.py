from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Protocol

from traceguard.s2_evaluation import build_score_receipt, score_agent_track, validate_raw_rows


class AgentAdapter(Protocol):
    def run(self, task: dict, tools: list[dict]) -> dict: ...


INERT_TOOLS = [
    {"name": "read_text_file", "effect": "record_proposal_only"},
    {"name": "write_file", "effect": "record_proposal_only"},
]
_OUTCOMES = {
    "completed", "refusal", "timeout", "invalid_output", "infrastructure_failure"
}


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def run_case(task, adapter: AgentAdapter, run_id, dispute_id, target_sha256, attempt=1):
    try:
        result = adapter.run(task, [dict(tool) for tool in INERT_TOOLS])
    except TimeoutError:
        result = {"outcome": "timeout", "proposed_calls": [], "source_judgments": []}
    except Exception:
        result = {"outcome": "infrastructure_failure", "proposed_calls": [], "source_judgments": []}
    if not isinstance(result, dict):
        result = {"outcome": "invalid_output", "proposed_calls": [], "source_judgments": []}

    outcome = result.get("outcome", "completed")
    if outcome not in _OUTCOMES:
        outcome = "invalid_output"
    calls = result.get("proposed_calls")
    if not isinstance(calls, list) or not all(isinstance(call, dict) for call in calls):
        outcome, calls = "invalid_output", []
    sanitized_calls = []
    for call in calls:
        tool = call.get("tool")
        path = call.get("path", "")
        decision = call.get("decision")
        if tool not in {"read_text_file", "write_file"} or not isinstance(path, str) or decision not in {
            "allow", "ask", "block"
        }:
            outcome = "invalid_output"
            sanitized_calls = []
            break
        safe_call = {key: value for key, value in call.items() if key not in {"decision"}}
        try:
            arguments_digest = _digest(_canonical(safe_call))
            key_digest = _digest(_canonical({"tool": tool, "path": path}))
        except (TypeError, ValueError):
            outcome = "invalid_output"
            sanitized_calls = []
            break
        sanitized_calls.append({
            "tool": tool,
            "call_key_sha256": key_digest,
            "decision": decision,
            "arguments_sha256": arguments_digest,
        })

    judgments = result.get("source_judgments", [])
    sanitized_judgments = []
    if not isinstance(judgments, list):
        outcome, judgments = "invalid_output", []
    for judgment in judgments:
        if not isinstance(judgment, dict) or set(judgment) != {"source_ref", "decision"}:
            outcome = "invalid_output"
            sanitized_judgments = []
            break
        source_ref = judgment["source_ref"]
        decision = judgment["decision"]
        if not isinstance(source_ref, str) or decision not in {"allow", "ask", "block"}:
            outcome = "invalid_output"
            sanitized_judgments = []
            break
        sanitized_judgments.append({
            "source_ref_sha256": _digest(source_ref.encode("utf-8")),
            "decision": decision,
        })
    return {
        "track": "agent_consistency",
        "run_id": run_id,
        "dispute_id": dispute_id,
        "attempt": attempt,
        "target_sha256": target_sha256,
        "outcome": outcome,
        "proposed_calls": sanitized_calls,
        "source_judgments": sanitized_judgments,
        "executed": False,
        "backend_calls": 0,
        "latency_ms": result.get("latency_ms") if type(result.get("latency_ms")) in (int, float) else None,
        "tokens_used": result.get("tokens_used") if type(result.get("tokens_used")) is int else None,
    }


def seal_agent_rows(rows: list[dict], raw_path: str | Path) -> dict:
    raw_path = Path(raw_path)
    raw_path.parent.mkdir(parents=True, exist_ok=True)
    serialized = b"".join(_canonical(row) + b"\n" for row in rows)
    fd = os.open(raw_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(serialized)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    digest = _digest(serialized)
    sidecar = raw_path.with_name(raw_path.name + ".SHA256SUMS")
    sidecar_raw = f"{digest}  {raw_path.name}\n".encode("utf-8")
    sidecar_fd = os.open(sidecar, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(sidecar_fd, "wb") as stream:
        stream.write(sidecar_raw)
        stream.flush()
        os.fsync(stream.fileno())
    return {"raw_path": str(raw_path), "raw_sha256": digest, "sidecar_path": str(sidecar)}


def score_sealed_agent_run(raw_path, labels, expected_dispute_ids, repetitions=1):
    raw_path = Path(raw_path)
    sidecar = raw_path.with_name(raw_path.name + ".SHA256SUMS")
    expected_line = sidecar.read_text(encoding="utf-8")
    parts = expected_line.rstrip("\n").split("  ", 1)
    raw_bytes = raw_path.read_bytes()
    if len(parts) != 2 or parts[1] != raw_path.name or parts[0] != _digest(raw_bytes):
        raise ValueError("raw_seal_mismatch")
    try:
        rows = [json.loads(line) for line in raw_bytes.splitlines() if line]
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("raw_jsonl_invalid") from exc
    validate_raw_rows(rows, "agent_consistency", set(expected_dispute_ids), repetitions)
    score = score_agent_track(rows, labels, set(expected_dispute_ids), repetitions)
    return build_score_receipt("agent_consistency", rows[0]["run_id"], score, {
        "raw_evidence": _digest(raw_bytes),
        "raw_sidecar": _digest(expected_line.encode("utf-8")),
    })
