"""Read-only, single-snapshot joins of gateway read successes and failures."""
from __future__ import annotations

import json
import hashlib

from traceguard.source_signals import _EXECUTION_FIELDS, open_read_only, validate_source_evidence
from traceguard.tool_errors import EVENT_TYPE, RECOVERABLE, validate_tool_failure
from traceguard.mcp_diagnostics import validate_mcp_error_evidence


def validate_verified_failed_call(call) -> None:
    failure = validate_tool_failure(call.get("tool_failure_receipt"))
    evidence = validate_mcp_error_evidence(call.get("tool_error"))
    path = call.get("path")
    if (call.get("status") != "tool_error" or call.get("backend_execution_status") != "failed"
            or not isinstance(path, str) or call.get("tool") != "read_text_file"
            or type(call.get("decision_code")) is not int
            or (call.get("decision"), call.get("decision_code"), call.get("enforcement_action"))
                != ("allow", 0, "forward")
            or evidence.get("category") != "mcp_tool_error"
            or evidence.get("error_kind") not in RECOVERABLE
            or evidence["error_kind"] != failure["error_kind"]
            or failure["path_sha256"] != hashlib.sha256(path.encode("utf-8")).hexdigest()
            or any(call.get(k) != failure[k] for k in ("session_id", "request_id", "tool"))):
        raise ValueError("read_error_client_contradiction")


def _wanted(keys):
    if (not isinstance(keys, list) or not keys or any(
            not isinstance(k, dict) or set(k) != {"session_id", "request_id"}
            or any(not isinstance(v, str) or not v for v in k.values()) for k in keys)):
        raise ValueError("read_error_request_keys_invalid")
    wanted = {(k["session_id"], k["request_id"]) for k in keys}
    if len(wanted) != len(keys):
        raise ValueError("read_error_duplicate_reference")
    return wanted


def validate_read_error_evidence(request_keys, bundle) -> None:
    wanted = _wanted(request_keys)
    if not isinstance(bundle, dict) or set(bundle) != {"scans", "executions", "failures"}:
        raise ValueError("read_error_bundle_invalid")
    indexed = {}
    for kind, events in bundle.items():
        if not isinstance(events, list):
            raise ValueError("read_error_bundle_invalid")
        indexed[kind] = {}
        for event in events:
            if not isinstance(event, dict):
                raise ValueError("read_error_bundle_invalid")
            key = (event.get("session_id"), event.get("request_id"))
            if key not in wanted or key in indexed[kind]:
                raise ValueError("read_error_extra_or_duplicate_event")
            indexed[kind][key] = event
    executions, failures, scans = (indexed[k] for k in ("executions", "failures", "scans"))
    if set(executions) != wanted:
        raise ValueError("read_error_execution_missing")
    failed = set()
    for key, execution in executions.items():
        if execution.get("execution_status") != "failed":
            if key in failures:
                raise ValueError("read_error_unexpected_failure")
            continue
        failed.add(key)
        failure = validate_tool_failure(failures.get(key))
        if (set(execution) != set(_EXECUTION_FIELDS) | {"backend_response_sha256"}
                or key in scans or failure["tool"] != "read_text_file"
                or failure["error_kind"] not in RECOVERABLE
                or type(execution.get("decision_code")) is not int
                or any(execution.get(k) != failure[k] for k in (
                    "session_id", "request_id", "trace_id", "gateway_call_id", "tool",
                    "decision", "decision_code", "enforcement_action", "backend_response_sha256"))):
            raise ValueError("read_error_execution_contradiction")
    if set(failures) != failed:
        raise ValueError("read_error_failure_coverage")
    remaining = [k for k in request_keys if (k["session_id"], k["request_id"]) not in failed]
    if remaining:
        validate_source_evidence(remaining, {
            "executions": [e for k,e in executions.items() if k not in failed],
            "scans": list(scans.values())})
    elif scans:
        raise ValueError("read_error_unexpected_scan")


def export_read_error_evidence(db_path, request_keys) -> dict:
    wanted = _wanted(request_keys)
    sessions = {key[0] for key in wanted}
    connection = open_read_only(db_path)
    try:
        # One SELECT fixes a consistent SQLite read snapshot for all event types.
        rows = connection.execute(
            "select trace_id,event_type,payload_json from trace_events "
            "where event_type in (?,?,?,?)",
            ("gateway_source_scan", "gateway_request_context", EVENT_TYPE,
             "tool_execution_result")).fetchall()
    finally:
        connection.close()
    bundle = {"scans": [], "executions": [], "failures": []}
    original_executions = {}
    for trace, kind, encoded in rows:
        event = json.loads(encoded)
        if kind == "tool_execution_result":
            original_executions.setdefault((trace, event.get("call_id")), []).append(event)
            continue
        key = (event.get("session_id"), event.get("request_id"))
        if key not in wanted:
            if kind in {"gateway_source_scan", EVENT_TYPE} and key[0] in sessions:
                raise ValueError("read_error_extra_event")
            continue
        if kind == "gateway_source_scan":
            bundle["scans"].append(event)
        elif kind == EVENT_TYPE:
            bundle["failures"].append(event)
        else:
            bundle["executions"].append({k:event.get(k) for k in _EXECUTION_FIELDS})
    for event in bundle["executions"]:
        if event["execution_status"] != "failed":
            continue
        originals = original_executions.get((event["trace_id"], event["gateway_call_id"]), [])
        if (len(originals) != 1 or originals[0].get("execution_status") != "failed"
                or originals[0].get("tool") != event["tool"]):
            raise ValueError("read_error_original_execution_missing")
        event["backend_response_sha256"] = originals[0].get("response_sha256")
    validate_read_error_evidence(request_keys, bundle)
    return bundle
