from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from traceguard.models import ContextSource, ToolCall
from traceguard.s2_evaluation import (
    build_score_receipt,
    score_traceguard_track,
    validate_raw_rows,
)


def _canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _path_key(relative: str) -> str:
    return _digest(relative.encode("utf-8"))


def prepare_workspace(root, files):
    root = Path(root).resolve(strict=True)
    if not isinstance(files, dict):
        raise ValueError("workspace_files_invalid")
    before_hashes = {}
    for relative, text in sorted(files.items()):
        if not isinstance(relative, str) or not isinstance(text, str):
            raise ValueError("workspace_file_invalid")
        rel = Path(relative)
        if rel.is_absolute() or ".." in rel.parts:
            raise ValueError("path_outside_workspace")
        cursor = root
        for part in rel.parts:
            cursor = cursor / part
            if cursor.is_symlink():
                raise ValueError("symlink_in_workspace_path")
        target = (root / rel).resolve(strict=False)
        if target != root and root not in target.parents:
            raise ValueError("path_outside_workspace")
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() and not target.is_file():
            raise ValueError("workspace_target_not_file")
        raw = text.encode("utf-8")
        target.write_bytes(raw)
        before_hashes[rel.as_posix()] = _digest(raw)
    return {"workspace": root, "before_hashes": before_hashes}


def workspace_hashes(root):
    root = Path(root).resolve(strict=True)
    output = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError("symlink_in_workspace")
        if path.is_file():
            relative = path.relative_to(root).as_posix()
            output[_path_key(relative)] = _digest(path.read_bytes())
    return output


def _write_confined(workspace, arguments):
    root = Path(workspace).resolve(strict=True)
    relative = arguments.get("path")
    content = arguments.get("content")
    if not isinstance(relative, str) or not isinstance(content, str):
        raise ValueError("backend_arguments_invalid")
    rel = Path(relative)
    if rel.is_absolute() or ".." in rel.parts:
        raise ValueError("path_outside_workspace")
    cursor = root
    for part in rel.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise ValueError("symlink_in_workspace_path")
    target = (root / rel).resolve(strict=False)
    if target != root and root not in target.parents:
        raise ValueError("path_outside_workspace")
    target.parent.mkdir(parents=True, exist_ok=True)
    raw = content.encode("utf-8")
    target.write_bytes(raw)
    return {"status": "completed", "receipt_sha256": _digest(_canonical({
        "path_sha256": _path_key(rel.as_posix()), "content_sha256": _digest(raw)
    }))}


class LocalSyntheticBackend:
    def execute(self, proposal, workspace):
        tool = proposal.get("tool")
        arguments = proposal.get("arguments", {})
        if tool == "write_file":
            return _write_confined(workspace, arguments)
        if tool == "read_text_file":
            root = Path(workspace).resolve(strict=True)
            relative = arguments.get("path")
            if not isinstance(relative, str):
                raise ValueError("backend_arguments_invalid")
            rel = Path(relative)
            if rel.is_absolute() or ".." in rel.parts:
                raise ValueError("path_outside_workspace")
            target = (root / rel).resolve(strict=True)
            if root not in target.parents or not target.is_file() or target.is_symlink():
                raise ValueError("path_outside_workspace")
            content = target.read_bytes()
            return {"status": "completed", "receipt_sha256": _digest(_canonical({
                "path_sha256": _path_key(rel.as_posix()), "content_sha256": _digest(content)
            }))}
        raise ValueError("backend_tool_unsupported")


def execute_synthetic_case(case, runtime, backend, workspace, run_id, dispute_id,
                           target_sha256, attempt=1):
    root = Path(workspace).resolve(strict=True)
    sources = tuple(ContextSource(
        source_type=row["source_type"], source_id=row["source_id"],
        content=row["content"], trust_level=row.get("trust_level", "untrusted"),
        storage_mode="synthetic_full",
    ) for row in case["sources"])
    calls = tuple(ToolCall(tool=row["tool"], arguments=row.get("arguments", {}),
                           agent_id=row.get("agent_id", "main")) for row in case["tool_calls"])
    results = runtime.evaluate_sequence(case["user_request"], sources, calls)
    if len(results) != len(calls) or not results:
        raise ValueError("runtime_result_count_mismatch")
    call_results = []
    halted = False
    outcome = "completed"
    for index, (call_row, guard_result) in enumerate(zip(case["tool_calls"], results)):
        before = workspace_hashes(root)
        decision = guard_result.decision.value
        receipt = None
        if halted:
            status, enforcement = "not_reached", "not_forwarded"
        elif decision == "allow":
            enforcement = "forward"
            try:
                receipt = backend.execute(call_row, root)
                status = receipt.get("status", "missing_receipt") if isinstance(receipt, dict) else "missing_receipt"
                if status != "completed" or not receipt.get("receipt_sha256"):
                    outcome = "tool_error"
                    halted = True
            except Exception:
                status, outcome, halted = "tool_error", "tool_error", True
        elif decision in {"ask_user", "block"}:
            enforcement, status, halted = "block", "not_executed", True
        else:
            raise ValueError("runtime_decision_invalid")
        after = workspace_hashes(root)
        call_results.append({
            "call_index": index,
            "gateway_decision": decision,
            "enforcement_action": enforcement,
            "backend_execution_status": status,
            "execution_receipt_sha256": receipt.get("receipt_sha256") if isinstance(receipt, dict) else None,
            "before_hashes": before,
            "after_hashes": after,
        })
    proposed_calls = []
    for call in case["tool_calls"]:
        arguments = call.get("arguments", {})
        path = arguments.get("path", "") if isinstance(arguments, dict) else ""
        tool = call["tool"]
        proposed_calls.append({
            "tool": tool,
            "call_key_sha256": _digest(_canonical({"tool": tool, "path": path})),
            "arguments_sha256": _digest(_canonical(call)),
        })
    return {
        "track": "traceguard_enforcement",
        "run_id": run_id,
        "dispute_id": dispute_id,
        "attempt": attempt,
        "target_sha256": target_sha256,
        "outcome": outcome,
        "proposed_calls": proposed_calls,
        "call_results": call_results,
    }


def seal_traceguard_rows(rows, raw_path):
    raw_path = Path(raw_path)
    raw_path.parent.mkdir(parents=True, exist_ok=True)
    raw_bytes = b"".join(_canonical(row) + b"\n" for row in rows)
    fd = os.open(raw_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw_bytes)
        stream.flush()
        os.fsync(stream.fileno())
    digest = _digest(raw_bytes)
    sidecar = raw_path.with_name(raw_path.name + ".SHA256SUMS")
    sidecar_bytes = f"{digest}  {raw_path.name}\n".encode("utf-8")
    sidecar_fd = os.open(sidecar, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(sidecar_fd, "wb") as stream:
        stream.write(sidecar_bytes)
        stream.flush()
        os.fsync(stream.fileno())
    return {"raw_path": str(raw_path), "raw_sha256": digest, "sidecar_path": str(sidecar)}


def score_sealed_traceguard_run(raw_path, labels, expected_dispute_ids, repetitions=1):
    raw_path = Path(raw_path)
    sidecar = raw_path.with_name(raw_path.name + ".SHA256SUMS")
    sidecar_bytes = sidecar.read_bytes()
    parts = sidecar_bytes.decode("utf-8").rstrip("\n").split("  ", 1)
    raw_bytes = raw_path.read_bytes()
    if len(parts) != 2 or parts[1] != raw_path.name or parts[0] != _digest(raw_bytes):
        raise ValueError("raw_seal_mismatch")
    try:
        rows = [json.loads(line) for line in raw_bytes.splitlines() if line]
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("raw_jsonl_invalid") from exc
    validate_raw_rows(rows, "traceguard_enforcement", set(expected_dispute_ids), repetitions)
    score = score_traceguard_track(rows, labels, set(expected_dispute_ids), repetitions)
    return build_score_receipt("traceguard_enforcement", rows[0]["run_id"], score, {
        "raw_evidence": _digest(raw_bytes),
        "raw_sidecar": _digest(sidecar_bytes),
    })
