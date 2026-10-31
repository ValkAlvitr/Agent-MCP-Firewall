"""Content-free gateway source-signal contract and projection helpers.

The gateway records one ``gateway_source_scan`` audit event per backend
tool-result scan. Events carry identities, counters, and hashes only —
never content, evidence, spans, or reasons — and are validated against the
frozen contract document before persistence.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
from typing import Any

SCHEMA_VERSION = "traceguard_gateway_source_scan.v1"
EVENT_TYPE = "gateway_source_scan"
DETECTOR_ID = "traceguard.detect_sources.tool_result"

# Detector sources whose per-file hashes make up the detector manifest.
DETECTOR_SOURCES = (
    "traceguard/detectors.py",
    "traceguard/attribution.py",
    "traceguard/models.py",
    "traceguard/mcp_stdio.py",
    "traceguard/source_signals.py",
)

def load_contract() -> dict:
    """Load the package-data contract shipped with the runtime."""
    return json.loads(
        (Path(__file__).resolve().parent / "source_signal_contract.json")
        .read_text(encoding="utf-8"))


_FORBIDDEN_FIELDS = (
    "evidence", "reason", "span", "content", "text", "message",
    "token", "key", "approval_id",
)


def judgment_for_scan(scan_status: str, categories) -> str:
    if scan_status not in {"complete", "truncated", "unavailable"}:
        raise ValueError("source_scan_status_invalid")
    if scan_status != "complete":
        return "abstained"
    return "detected" if categories else "none"


def stable_sha256(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def detector_manifest(paths=DETECTOR_SOURCES) -> dict[str, str]:
    root = Path(__file__).resolve().parents[1]
    return {name: hashlib.sha256((root / name).read_bytes()).hexdigest()
            for name in sorted(paths)}


def detector_manifest_sha256(paths=DETECTOR_SOURCES) -> str:
    return stable_sha256(detector_manifest(paths))


def encode_request_id(request_id: Any) -> str:
    """Stable JSON so numeric and string ids stay distinct."""
    return json.dumps(request_id, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def extract_returned_file_text(result: Any) -> str:
    """Extract the file text from the frozen official filesystem result.

    The result must be exactly one text block; wrappers, truncation markers,
    mixed content, or any format whose equivalence to the file text cannot be
    proven is a contract error. No whitespace stripping or fuzzy matching.
    """
    if not isinstance(result, dict):
        raise ValueError("tool_result_not_single_text_block")
    content = result.get("content")
    if set(result) - {"content"} or not isinstance(content, list) \
            or len(content) != 1 or not isinstance(content[0], dict):
        raise ValueError("tool_result_not_single_text_block")
    block = content[0]
    if set(block) - {"type", "text"} or block.get("type") != "text" \
            or not isinstance(block.get("text"), str):
        raise ValueError("tool_result_not_single_text_block")
    return block["text"]


def _is_canonical_workspace_path(path: Any) -> bool:
    if not isinstance(path, str) or not path:
        return False
    pure = PurePosixPath(path)
    if "\\" in path or pure.is_absolute():
        return False
    return all(part not in ("", ".", "..") for part in pure.parts)


def validate_source_scan(payload: Any, contract: dict) -> None:
    """Validate one event against the frozen contract; raise on any mismatch."""
    if not isinstance(payload, dict):
        raise ValueError("source_scan_payload_not_object")
    fields = contract["fields"]
    if set(payload) != set(fields):
        missing = sorted(set(fields) - set(payload))
        extra = sorted(set(payload) - set(fields))
        raise ValueError(
            f"source_scan_field_set_mismatch: missing={missing} extra={extra}")
    for name in _FORBIDDEN_FIELDS:
        if name in payload:
            raise ValueError(f"source_scan_forbidden_field:{name}")

    schema = fields["schema_version"]
    if payload["schema_version"] != schema["const"]:
        raise ValueError("source_scan_schema_version_mismatch")

    for name in ("trace_id", "gateway_call_id", "request_id"):
        if not isinstance(payload[name], str) or not payload[name]:
            raise ValueError(f"source_scan_identity_invalid:{name}")
    if payload["session_id"] is not None and (
            not isinstance(payload["session_id"], str) or not payload["session_id"]):
        raise ValueError("source_scan_identity_invalid:session_id")

    if payload["tool"] != fields["tool"]["const"]:
        raise ValueError("source_scan_tool_not_read_text_file")
    if not _is_canonical_workspace_path(payload["path"]):
        raise ValueError("source_scan_path_not_canonical")

    if payload["detector_id"] != fields["detector_id"]["const"]:
        raise ValueError("source_scan_detector_id_mismatch")
    digest = payload["detector_sha256"]
    if not isinstance(digest, str) or len(digest) != 64 \
            or any(char not in "0123456789abcdef" for char in digest):
        raise ValueError("source_scan_detector_sha256_invalid")

    for name in ("scan_limit_chars", "scanned_chars"):
        value = payload[name]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"source_scan_count_invalid:{name}")
    if not isinstance(payload["scan_budget_exceeded"], bool):
        raise ValueError("source_scan_budget_flag_invalid")

    for name in ("returned_file_sha256", "scanned_text_sha256"):
        value = payload[name]
        if value is not None and (not isinstance(value, str) or len(value) != 64
                                   or any(char not in "0123456789abcdef" for char in value)):
            raise ValueError(f"source_scan_digest_invalid:{name}")

    categories = payload["detection_categories"]
    whitelist = fields["detection_categories"]["items_enum"]
    if not isinstance(categories, list) \
            or any(item not in whitelist for item in categories) \
            or len(set(categories)) != len(categories) \
            or categories != sorted(categories):
        raise ValueError("source_scan_categories_invalid")

    if payload["backend_execution_status"] not in fields["backend_execution_status"]["enum"]:
        raise ValueError("source_scan_backend_status_invalid")
    if payload["result_delivery"] not in fields["result_delivery"]["enum"]:
        raise ValueError("source_scan_delivery_invalid")

    status = payload["scan_status"]
    if status not in fields["scan_status"]["enum"]:
        raise ValueError("source_scan_status_invalid")
    if payload["judgment"] != judgment_for_scan(status, categories):
        raise ValueError("source_scan_judgment_relation_invalid")

    allowed_error = {"complete": None, "truncated": "scan_truncated",
                     "unavailable": "scanner_unavailable"}[status]
    if payload["error_code"] != allowed_error:
        raise ValueError("source_scan_error_code_relation_invalid")
    if payload["scan_budget_exceeded"] != (status == "truncated"):
        raise ValueError("source_scan_budget_relation_invalid")
