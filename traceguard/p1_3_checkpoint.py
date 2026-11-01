"""Read-only validation of an immutable P1-3 interrupted-run checkpoint."""

from __future__ import annotations

import hashlib
import json
import re
import stat
from pathlib import Path, PurePosixPath

_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def _read_json(root: Path, relative: str):
    return json.loads((root / relative).read_text(encoding="utf-8"))


def _indexed_files(root: Path, expected_index_sha256: str) -> list[str]:
    index = root / "SHA256SUMS"
    if index.is_symlink() or not index.is_file():
        raise ValueError("checkpoint_index_missing")
    if stat.S_IMODE(index.stat().st_mode) != 0o400:
        raise ValueError("checkpoint_index_not_sealed")
    data = index.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected_index_sha256:
        raise ValueError("checkpoint_index_binding_mismatch")
    listed: dict[str, str] = {}
    for line in data.decode("ascii").splitlines():
        digest, separator, name = line.partition("  ")
        path = PurePosixPath(name)
        if (not separator or not _SHA256.fullmatch(digest) or not name
                or path.is_absolute() or ".." in path.parts
                or path.as_posix() != name or name == "SHA256SUMS"
                or name in listed):
            raise ValueError("checkpoint_index_invalid")
        listed[name] = digest
    actual: dict[str, Path] = {}
    for path in root.rglob("*"):
        if path.is_symlink():
            raise ValueError("checkpoint_symlink_forbidden")
        if path.is_file():
            relative = path.relative_to(root).as_posix()
            if relative != "SHA256SUMS":
                if stat.S_IMODE(path.stat().st_mode) != 0o400:
                    raise ValueError("checkpoint_file_not_sealed")
                actual[relative] = path
        elif not path.is_dir():
            raise ValueError("checkpoint_special_file_forbidden")
    if set(actual) != set(listed):
        raise ValueError("checkpoint_index_inventory_mismatch")
    for name, path in actual.items():
        if hashlib.sha256(path.read_bytes()).hexdigest() != listed[name]:
            raise ValueError("checkpoint_file_hash_mismatch")
    return sorted(listed)


def inspect_checkpoint(root: Path, *, schedule: list[dict], expected: dict) -> dict:
    """Verify sealed artifacts, run prefix and continuation blockers without mutation."""
    root = Path(root)
    blockers: list[str] = []
    errors: list[str] = []
    valid_records = 0
    try:
        if root.is_symlink() or not root.is_dir():
            raise ValueError("checkpoint_root_invalid")
        names = _indexed_files(root, expected["index_sha256"])
        manifest = _read_json(root, "run-manifest.json")
        binding_fields = {
            "target_commit": "target_commit",
            "target_image": "target_image",
            "protocol_sha256": "protocol_sha256",
            "thresholds_sha256": "thresholds_sha256",
            "dataset_manifest_sha256": "dataset_manifest_sha256",
            "source_signal_contract_sha256": "source_signal_contract_sha256",
            "model": "model",
            "schedule_sha256": "schedule_sha256",
        }
        for field, expected_field in binding_fields.items():
            if manifest.get(field) != expected.get(expected_field):
                blockers.append("binding_mismatch:" + expected_field)
        if manifest.get("repetitions") != 2 or manifest.get("random_seed") != expected.get("random_seed"):
            blockers.append("schedule_parameters_mismatch")

        status = _read_json(root, "run-status.json")
        cleanup = _read_json(root, "cleanup-result.json")
        final_accounting = _read_json(root, "final-model-accounting.json")
        readiness = _read_json(root, "readiness-accounting.json")
        if status.get("status") != "incomplete" or status.get("run_id") != manifest.get("run_id"):
            raise ValueError("checkpoint_status_invalid")
        if cleanup.get("run_id") != manifest.get("run_id") or cleanup.get("cleanup_ok") is not True:
            blockers.append("cleanup_not_verified")
        if readiness.get("ok") is not True or readiness.get("usage_error") is not None:
            blockers.append("readiness_usage_unreconciled")
        if final_accounting.get("ok") is not True:
            blockers.append("final_accounting_invalid")
        if final_accounting.get("usage_error") is not None:
            blockers.append("provider_usage_unreconciled")
        if final_accounting.get("tokens_reserved", 0):
            blockers.append("provider_usage_reservation_retained")
        known_case_tokens = sum(row.get("tokens_used", 0) for row in raw_runtime_rows(root))
        if (final_accounting.get("tokens_total")
                != readiness.get("tokens_total", 0) + known_case_tokens):
            raise ValueError("checkpoint_final_accounting_mismatch")
        if final_accounting.get("last_model_error", None) is None and final_accounting.get("usage_error"):
            blockers.append("model_failure_category_unknown")
        failure = status.get("failure")
        if isinstance(failure, str) and failure.startswith("hard_stop_"):
            blockers.append("hard_stop_cannot_resume")
        if failure != "model_accounting_invalid":
            blockers.append("failure_not_verified_transport")

        raw_path = root / "raw-runtime.jsonl"
        raw_rows = [json.loads(line) for line in raw_path.read_text(encoding="utf-8").splitlines()
                    if line.strip()]
        if status.get("rows") != len(raw_rows) or len(raw_rows) > len(schedule):
            raise ValueError("checkpoint_row_count_mismatch")
        targets: set[tuple[str, str]] = set()
        for index, row in enumerate(raw_rows):
            planned = schedule[index]
            if (row.get("order_index") != index + 1
                    or row.get("case_id") != planned.get("case_id")
                    or row.get("repetition") != planned.get("repetition")):
                raise ValueError("checkpoint_schedule_prefix_mismatch")
            if row.get("runtime_schema_version") != "traceguard_p1_3_runtime.v3":
                raise ValueError("checkpoint_runtime_schema_mismatch")
            targets.add((row.get("target_commit"), row.get("target_image")))
            if row.get("target_commit") != expected.get("target_commit"):
                blockers.append("binding_mismatch:target_commit")
            if row.get("target_image") != expected.get("target_image"):
                blockers.append("binding_mismatch:target_image")
        if len(targets) > 1:
            raise ValueError("checkpoint_mixed_target")

        journal_dirs = sorted((root / "case-journal").iterdir(), key=lambda p: p.name)
        if len(journal_dirs) < len(raw_rows) or len(journal_dirs) > len(raw_rows) + 1:
            raise ValueError("checkpoint_journal_count_mismatch")
        for index, directory in enumerate(journal_dirs):
            if directory.is_symlink() or not directory.is_dir() or directory.name != f"{index + 1:04d}":
                raise ValueError("checkpoint_journal_order_invalid")
            planned = schedule[index]
            request = _read_json(root, f"case-journal/{directory.name}/case-request.json")
            result = _read_json(root, f"case-journal/{directory.name}/agent-result.json")
            accounting = _read_json(root, f"case-journal/{directory.name}/model-accounting.json")
            if request != planned:
                raise ValueError("checkpoint_journal_request_mismatch")
            if accounting.get("ok") is not True:
                raise ValueError("checkpoint_journal_accounting_invalid")
            if index < len(raw_rows):
                row = raw_rows[index]
                if (accounting.get("usage_error") is not None
                        or accounting.get("tokens_reserved") != 0
                        or result.get("status") != row.get("model_outcome")
                        or result.get("token_usage") != row.get("tokens_used")
                        or accounting.get("tokens_total") != readiness.get("tokens_total", 0)
                        + sum(item.get("tokens_used", 0) for item in raw_rows[:index + 1])):
                    raise ValueError("checkpoint_journal_result_mismatch")
                valid_records += 1
            else:
                error = result.get("model_error") or accounting.get("last_model_error")
                if (result.get("status") != "error"
                        or accounting.get("usage_error") != "token_usage_unavailable_after_model_error"):
                    raise ValueError("checkpoint_terminal_attempt_not_captured")
                if not error or error.get("category") not in {"timeout", "connection"}:
                    blockers.append("model_failure_category_unknown")
                else:
                    blockers.append("transport_retry_requires_protocol_failure_record")
                if accounting.get("tokens_reserved", 0):
                    blockers.append("provider_usage_reservation_retained")
                if accounting.get("tokens_total") != final_accounting.get("tokens_total"):
                    raise ValueError("checkpoint_terminal_accounting_mismatch")

        if len(journal_dirs) != len(raw_rows) + 1:
            blockers.append("incomplete_checkpoint_without_terminal_attempt")
        audit_db = root / "audit-snapshot.db"
        if audit_db.is_symlink() or not audit_db.is_file() or audit_db.stat().st_size == 0:
            blockers.append("audit_snapshot_missing")
        evidence_result = _read_json(root, "evidence-preservation-result.json")
        if evidence_result.get("evidence_ok") is not False:
            raise ValueError("checkpoint_evidence_receipt_mismatch")
        return {"integrity": "verified", "valid_records": valid_records,
                "journal_count": len(journal_dirs), "indexed_files": len(names),
                "resume_allowed": False, "blockers": sorted(set(blockers))}
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        errors.append(str(exc) if str(exc).startswith("checkpoint_") else "checkpoint_invalid")
        return {"integrity": "error", "valid_records": valid_records,
                "resume_allowed": False, "blockers": [], "errors": errors}


def raw_runtime_rows(root: Path) -> list[dict]:
    return [json.loads(line) for line in (root / "raw-runtime.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()]
