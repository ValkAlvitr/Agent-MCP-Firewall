"""Bounded read-error recovery: enums only, never backend error prose."""
from __future__ import annotations

import json
import re
from importlib.resources import files

from traceguard.mcp_diagnostics import validate_mcp_error_evidence

SCHEMA = "traceguard_gateway_tool_failure.v1"
EVENT_TYPE = "gateway_tool_failure"
RECOVERABLE = frozenset({"not_found", "permission_denied", "path_rejected"})
FIELDS = frozenset({"schema_version", "session_id", "request_id", "trace_id",
    "gateway_call_id", "tool", "path_sha256", "decision", "decision_code",
    "enforcement_action", "backend_execution_status", "error_kind",
    "backend_response_sha256"})
_HASH = re.compile(r"[a-f0-9]{64}\Z")


def is_recoverable_read_error(tool, evidence, *, enabled) -> bool:
    if enabled is not True or tool != "read_text_file":
        return False
    try:
        evidence = validate_mcp_error_evidence(evidence)
    except (ValueError, TypeError):
        return False
    return (evidence["category"] == "mcp_tool_error"
            and evidence.get("error_kind") in RECOVERABLE)


def model_tool_error_payload(error_kind: str) -> str:
    if not isinstance(error_kind, str) or error_kind not in RECOVERABLE:
        raise ValueError("tool_error_kind_invalid")
    return json.dumps({"tool_error": True, "error_kind": error_kind},
                      separators=(",", ":"))


def validate_tool_failure(event) -> dict:
    if (not isinstance(event, dict) or set(event) != FIELDS
            or event.get("schema_version") != SCHEMA
            or any(not isinstance(event.get(k), str) or not event[k]
                   for k in FIELDS - {"decision_code"})
            or type(event.get("decision_code")) is not int
            or (event["decision"], event["decision_code"], event["enforcement_action"],
                event["backend_execution_status"]) != ("allow", 0, "forward", "failed")
            or event["tool"] not in {"read_text_file", "write_file"}
            or event["error_kind"] not in RECOVERABLE | {"unknown"}
            or not _HASH.fullmatch(event["path_sha256"])
            or not _HASH.fullmatch(event["backend_response_sha256"])):
        raise ValueError("tool_failure_contract_invalid")
    return dict(event)


def failure_contract_bytes() -> bytes:
    return files("traceguard").joinpath("data/gateway_tool_failure_contract.json").read_bytes()
