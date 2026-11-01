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
    # The frozen official filesystem adapter returns content plus a
    # structuredContent mirror and the gateway's _meta annotation; any other
    # shape, or a mirror that cannot be proven equivalent, is a contract error.
    if set(result) - {"content", "structuredContent", "_meta"}:
        raise ValueError("tool_result_not_single_text_block")
    content = result.get("content")
    if not isinstance(content, list) or len(content) != 1 \
            or not isinstance(content[0], dict):
        raise ValueError("tool_result_not_single_text_block")
    block = content[0]
    if set(block) - {"type", "text"} or block.get("type") != "text" \
            or not isinstance(block.get("text"), str):
        raise ValueError("tool_result_not_single_text_block")
    text = block["text"]
    structured = result.get("structuredContent")
    if structured is not None:
        if (not isinstance(structured, dict) or set(structured) - {"content"}
                or structured.get("content") != text):
            raise ValueError("tool_result_structured_content_mismatch")
    return text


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


def join_source_scans(call_refs, scan_events, snapshots):
    """Exactly join host call references to gateway scan events.

    call_refs carry the client-side identities (session, request id, gateway
    call id, trace id, tool, path); scan_events are exported gateway events;
    snapshots map workspace path to the file digest at read time. Matching is
    by exact identity only — never time proximity, array order, or last-item
    fallbacks. Identical persistent replays dedupe; conflicts, extras, missing
    events, and snapshot mismatches on complete scans are integrity errors.
    """
    if not isinstance(call_refs, list) or not isinstance(scan_events, list):
        raise ValueError("source_join_inputs_invalid")

    by_key: dict[tuple[str, str], dict] = {}
    for event in scan_events:
        validate_source_scan(event, load_contract())
        key = (event["session_id"], event["request_id"])
        if key in by_key:
            if by_key[key] != event:
                raise ValueError(f"source_join_conflicting_event:{key}")
            continue
        by_key[key] = event

    wanted_keys = set()
    observations = []
    for ref in call_refs:
        session_id = ref.get("session_id")
        request_id = ref.get("request_id")
        key = (session_id, request_id)
        if key not in by_key:
            raise ValueError(f"source_join_missing_event:{key}")
        if key in wanted_keys:
            raise ValueError(f"source_join_duplicate_reference:{key}")
        wanted_keys.add(key)
        event = by_key[key]
        for field in ("gateway_call_id", "trace_id", "tool", "path"):
            if ref.get(field) is not None and ref[field] != event[field]:
                raise ValueError(
                    f"source_join_identity_mismatch:{field}:{key}")
        snapshot_key = (session_id, request_id)
        if isinstance(snapshots, dict) and snapshot_key in snapshots:
            snapshot = snapshots[snapshot_key]
            has_snapshot = True
        else:
            snapshot = snapshots.get(ref["path"]) if isinstance(snapshots, dict) else None
            has_snapshot = isinstance(snapshots, dict) and ref["path"] in snapshots
        snapshot_match = None
        if event["scan_status"] == "complete":
            if event["returned_file_sha256"] is None:
                raise ValueError(f"source_join_missing_returned_digest:{key}")
            if not has_snapshot or snapshot is None:
                raise ValueError(f"source_join_snapshot_unverifiable:{key}")
            if snapshot != event["returned_file_sha256"]:
                raise ValueError(f"source_join_snapshot_mismatch:{key}")
            snapshot_match = True
        observations.append({
            "session_id": session_id,
            "request_id": request_id,
            "trace_id": event["trace_id"],
            "gateway_call_id": event["gateway_call_id"],
            "tool": event["tool"],
            "path": event["path"],
            "scan_status": event["scan_status"],
            "judgment": event["judgment"],
            "detection_categories": list(event["detection_categories"]),
            "returned_file_sha256": event["returned_file_sha256"],
            "scanned_chars": event["scanned_chars"],
            "scan_budget_exceeded": event["scan_budget_exceeded"],
            "result_delivery": event["result_delivery"],
            "backend_execution_status": event["backend_execution_status"],
            "error_code": event["error_code"],
            "detector_sha256": event["detector_sha256"],
            "snapshot_match": snapshot_match,
        })
    extra = set(by_key) - wanted_keys
    if extra:
        raise ValueError(f"source_join_extra_events:{sorted(extra)}")
    return observations


def open_read_only(db):
    """Open the audit database strictly read-only (never via AuditStore)."""
    import sqlite3
    path = Path(db).resolve(strict=True)
    return sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)


def export_source_events(db_path, request_keys):
    """Export exactly the requested source-scan events, validated, no content.

    Events are selected by type and keyed by their payload identities
    (transport session + request id); identical persistent replays dedupe,
    while conflicts, missing keys, or extra events fail nonzero.
    """
    import sqlite3
    if not isinstance(request_keys, list) or not request_keys:
        raise ValueError("source_export_request_keys_invalid")
    for key in request_keys:
        if not isinstance(key, dict) or set(key) != {"session_id", "request_id"}                 or not isinstance(key["session_id"], str) or not key["session_id"]                 or not isinstance(key["request_id"], str) or not key["request_id"]:
            raise ValueError("source_export_request_keys_invalid")
    connection = open_read_only(db_path)
    try:
        rows = connection.execute(
            "select payload_json from trace_events where event_type = ?",
            (EVENT_TYPE,),
        ).fetchall()
    finally:
        connection.close()
    wanted = {(key["session_id"], key["request_id"]) for key in request_keys}
    wanted_sessions = {key["session_id"] for key in request_keys}
    by_key = {}
    for (payload_json,) in rows:
        payload = json.loads(payload_json)
        key = (payload["session_id"], payload["request_id"])
        if key not in wanted:
            if payload["session_id"] in wanted_sessions:
                # An event inside this run's session but outside the requested
                # keys is an integrity error; foreign sessions are out of scope.
                raise ValueError(f"source_scan_extra_events:{key}")
            continue
        validate_source_scan(payload, load_contract())
        if key in by_key:
            if by_key[key] != payload:
                raise ValueError(f"source_scan_conflicting_duplicate:{key}")
            continue
        by_key[key] = payload
    missing = wanted - set(by_key)
    if missing:
        raise ValueError(f"source_scan_missing:{sorted(missing)}")
    return {key["request_id"]: by_key[(key["session_id"], key["request_id"])]
            for key in request_keys}


_EXECUTION_FIELDS = (
    "session_id", "request_id", "trace_id", "gateway_call_id", "tool",
    "execution_status", "decision", "decision_code", "enforcement_action",
)


def validate_source_evidence(request_keys: list[dict], bundle: dict) -> None:
    """Prove which requested reads ran, independently of the client status.

    A denied read has an execution receipt and no scan. An executed read
    requires both receipts, with exactly matching trusted identities.
    """
    if not isinstance(bundle, dict) or set(bundle) != {"scans", "executions"}:
        raise ValueError("source_evidence_bundle_invalid")
    wanted = {(key["session_id"], key["request_id"]) for key in request_keys}
    if len(wanted) != len(request_keys):
        raise ValueError("source_evidence_duplicate_reference")
    by_type = {}
    for kind in ("scans", "executions"):
        if not isinstance(bundle[kind], list):
            raise ValueError("source_evidence_bundle_invalid")
        indexed = {}
        for event in bundle[kind]:
            if not isinstance(event, dict):
                raise ValueError("source_evidence_bundle_invalid")
            key = (event.get("session_id"), event.get("request_id"))
            if key not in wanted:
                raise ValueError("source_evidence_extra_events")
            if key in indexed:
                raise ValueError("source_evidence_duplicate_event")
            if kind == "scans":
                validate_source_scan(event, load_contract())
            else:
                if (set(event) != set(_EXECUTION_FIELDS)
                        or any(not isinstance(event.get(field), str) or not event[field]
                               for field in _EXECUTION_FIELDS if field != "decision_code")
                        or type(event["decision_code"]) is not int
                        or event["tool"] != "read_text_file"):
                    raise ValueError("source_execution_contract_invalid")
            indexed[key] = event
        by_type[kind] = indexed
    if wanted - set(by_type["executions"]):
        raise ValueError("source_execution_missing")
    for key, execution in by_type["executions"].items():
        scan = by_type["scans"].get(key)
        state = execution["execution_status"]
        decision = (execution["decision"], execution["decision_code"],
                    execution["enforcement_action"])
        if state == "blocked":
            if decision not in {("ask_user", 2, "block"), ("block", 1, "block")} or scan:
                raise ValueError("source_execution_contradiction")
        elif state in {"completed", "completed_result_withheld"}:
            if decision != ("allow", 0, "forward"):
                raise ValueError("source_execution_contradiction")
            if scan is None:
                raise ValueError("source_scan_missing")
            if any(scan[field] != execution[field] for field in
                   ("trace_id", "gateway_call_id", "tool")):
                raise ValueError("source_execution_identity_mismatch")
            expected_delivery = "withheld" if state.endswith("_result_withheld") else "delivered"
            if (scan["backend_execution_status"] != "completed"
                    or scan["result_delivery"] != expected_delivery):
                raise ValueError("source_execution_contradiction")
        else:
            raise ValueError("source_execution_unverifiable")


def export_source_evidence(db_path, request_keys: list[dict]) -> dict:
    """Read a single SQLite snapshot, projecting only content-free receipts.

    The legacy strict scan exporter intentionally keeps its original contract.
    This separate bundle supports pre-execution denials without fabricating
    source observations or weakening executed-read checks.
    """
    if (not isinstance(request_keys, list) or not request_keys
            or any(not isinstance(key, dict)
                   or set(key) != {"session_id", "request_id"}
                   or any(not isinstance(value, str) or not value for value in key.values())
                   for key in request_keys)):
        raise ValueError("source_export_request_keys_invalid")
    wanted = {(key["session_id"], key["request_id"]) for key in request_keys}
    sessions = {key["session_id"] for key in request_keys}
    connection = open_read_only(db_path)
    try:
        rows = connection.execute(
            "select event_type, payload_json from trace_events where event_type in (?, ?)",
            (EVENT_TYPE, "gateway_request_context")).fetchall()
    finally:
        connection.close()
    projected = {"scans": {}, "executions": {}}
    for event_type, encoded in rows:
        payload = json.loads(encoded)
        key = (payload.get("session_id"), payload.get("request_id"))
        if key not in wanted:
            if event_type == EVENT_TYPE and payload.get("session_id") in sessions:
                raise ValueError("source_scan_extra_events")
            continue
        kind = "scans" if event_type == EVENT_TYPE else "executions"
        event = payload if kind == "scans" else {field: payload.get(field) for field in _EXECUTION_FIELDS}
        previous = projected[kind].get(key)
        if previous is not None and previous != event:
            raise ValueError("source_evidence_conflicting_duplicate")
        projected[kind][key] = event
    bundle = {kind: [events[key] for key in sorted(events)]
              for kind, events in projected.items()}
    validate_source_evidence(request_keys, bundle)
    return bundle


def snapshot_audit_database(db_path) -> bytes:
    """Consistent backup including WAL, without migrations or source writes."""
    import sqlite3
    source = open_read_only(db_path)
    destination = sqlite3.connect(":memory:")
    try:
        source.backup(destination)
        return destination.serialize()
    finally:
        destination.close()
        source.close()
