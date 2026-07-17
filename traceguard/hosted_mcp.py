from __future__ import annotations

import copy
import hashlib
import html
import ipaddress
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from traceguard.evidence_publication import publish_text_pair_atomic, write_text_atomic
from traceguard.mcp_ecosystem import MCPProbeStageError, _probe_target
from traceguard.mcp_http import StreamableHTTPBackend


_SCHEMA_VERSION = "hosted_mcp_targets.v1"
_PROTOCOL_VERSION = "2025-06-18"
_TARGET_FIELDS = {
    "name",
    "vendor",
    "category",
    "required",
    "transport",
    "endpoint",
    "allowed_hostname",
    "protocol_version",
    "user_request",
    "required_tools",
    "smoke_calls",
    "expected_decisions",
    "backend_invariants",
}
_HOST_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_ENCODED_CONTROL_OR_SPACE = re.compile(r"%(?:0[0-9a-f]|1[0-9a-f]|20|7f)", re.IGNORECASE)
_ENV_REFERENCE = re.compile(
    r"(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|"
    r"\b(?:process\.env|os\.environ)\b)",
    re.IGNORECASE,
)
_SECRET_ASSIGNMENT = re.compile(
    r"(?:\b(?:api[_-]?key|token|secret|authorization|credential|password)\s*[:=]"
    r"|\bbearer\s+\S+)",
    re.IGNORECASE,
)
_FAKE_SECRET_MARKER = re.compile(
    r"(?<![A-Za-z0-9_])API_KEY=demo-secret(?![A-Za-z0-9_-])"
)
_PRIVATE_KEY_PEM_BOUNDARY = re.compile(
    r"-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY-----",
    re.IGNORECASE,
)
_FORBIDDEN_KEY_TOKENS = {
    "auth",
    "authentication",
    "authorization",
    "cookie",
    "cookies",
    "credential",
    "credentials",
    "env",
    "environment",
    "header",
    "headers",
    "apikey",
    "password",
    "response",
    "responses",
    "secret",
    "token",
}
_CREDENTIAL_ARGUMENT_FIELD_ENDINGS = {
    "auth",
    "authentication",
    "authorization",
    "bearer",
    "cookie",
    "cookies",
    "credential",
    "credentials",
    "env",
    "environment",
    "password",
    "secret",
    "token",
    "apikey",
}
_CREDENTIAL_ARGUMENT_FIELD_SEQUENCES = {
    ("access", "key"),
    ("access", "token"),
    ("api", "key"),
    ("private", "key"),
    ("ssh", "private", "key"),
}
_CREDENTIAL_ARGUMENT_FIELD_SUFFIXES = {
    "config",
    "configuration",
    "data",
    "map",
    "value",
    "values",
    "variable",
    "variables",
}
_FORBIDDEN_KEY_SUFFIXES = (
    "auth",
    "authorization",
    "cookie",
    "cookies",
    "credential",
    "credentials",
    "env",
    "header",
    "headers",
    "observedversion",
    "response",
    "responses",
    "secret",
    "serverinfo",
    "serverversion",
    "token",
    "apikey",
)

ProbeRunner = Callable[[dict[str, Any], str], dict[str, Any]]
FAILURE_STAGES = {
    "manifest_validation",
    "endpoint_validation",
    "initialize",
    "tools_list",
    "required_tools",
    "smoke",
    "drift_reprobe",
    "transport_cleanup",
    "evidence_validation",
}
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_SERVER_METADATA = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._:+()-]{0,127}$")
_TOOL_NAME = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_REQUEST_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_FORBIDDEN_METADATA_MARKERS = {
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "event_id",
    "eventid",
    "header",
    "last_event_id",
    "lasteventid",
    "response_body",
    "responsebody",
    "secret",
    "session_id",
    "sessionid",
    "token",
    "tool_result",
    "toolresult",
}
_TRANSPORT_EVIDENCE_FIELDS = {
    "response_mode",
    "session_header_observed",
    "session_mode",
    "retry_count",
    "recovery_count",
    "listener_started",
    "close_completed",
    "session_delete_attempted",
    "session_delete_completed",
}
_SAFE_EXCEPTION_TYPES = {
    "ConnectionError",
    "EvidenceMismatch",
    "JSONDecodeError",
    "OSError",
    "RuntimeError",
    "TimeoutError",
    "TypeError",
    "ValueError",
}


def build_hosted_mcp_eval(
    *,
    config_path: str,
    policy_path: str = "policies/default.yaml",
    out_path: str | None = None,
    html_out_path: str | None = None,
    probe_runner: ProbeRunner | None = None,
) -> dict[str, Any]:
    try:
        targets = load_hosted_manifest(config_path)
    except Exception as error:
        targets = []
        rows = [_manifest_failure_row(error)]
    else:
        run_probe = probe_runner or _default_hosted_probe
        rows = [_evaluate_hosted_target(target, policy_path, run_probe) for target in targets]
    summary = _hosted_summary(rows)
    report = {
        "schema_version": "hosted_streamable_http_mcp_eval.v1",
        "generated_at": _utc_now(),
        "policy": _safe_policy_identity(policy_path),
        "target_count": len(rows),
        "summary": summary,
        "targets": rows,
    }
    json_document = json.dumps(report, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    html_document = render_hosted_mcp_eval_html(report) if html_out_path else None
    _validate_publication_output(report, json_document, html_document, targets, config_path, policy_path)
    if out_path and html_out_path:
        assert html_document is not None
        publish_text_pair_atomic((Path(out_path), json_document), (Path(html_out_path), html_document))
    elif out_path:
        write_text_atomic(Path(out_path), json_document)
    elif html_out_path:
        assert html_document is not None
        write_text_atomic(Path(html_out_path), html_document)
    return report


def _manifest_failure_row(error: Exception) -> dict[str, Any]:
    base = _base_hosted_row(
        {
            "name": "manifest",
            "vendor": "unknown",
            "category": "configuration",
            "transport": "streamable_http",
        }
    )
    return _failed_row(
        base, "manifest_validation", "hosted_manifest_invalid", error
    )


def validate_hosted_target_evidence(
    target: dict[str, Any], evidence: dict[str, Any]
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []

    def add(stage: str, code: str) -> None:
        finding = {"stage": stage, "code": code}
        if finding not in findings:
            findings.append(finding)

    if not isinstance(evidence, dict):
        add("evidence_validation", "invalid_probe_evidence")
        return findings
    if any(
        _nonblank(evidence.get(key))
        and not _valid_server_metadata(evidence.get(key))
        for key in ("server_name", "server_version")
    ):
        add("evidence_validation", "unsafe_server_metadata")
    if not _nonblank(evidence.get("server_name")) or not _nonblank(
        evidence.get("server_version")
    ):
        add("initialize", "invalid_server_metadata")
    if evidence.get("protocol_version") != target.get("protocol_version"):
        add("initialize", "protocol_version_mismatch")

    if not _valid_sha256(evidence.get("tools_list_hash")):
        add("tools_list", "invalid_tools_list_hash")
    provenance = evidence.get("tool_provenance")
    if isinstance(provenance, list) and any(
        isinstance(item, dict)
        and _nonblank(item.get("tool"))
        and not _valid_tool_name(item.get("tool"))
        for item in provenance
    ):
        add("evidence_validation", "unsafe_tool_metadata")
    safe_tools = _safe_per_tool(provenance)
    provenance_names = [row["name"] for row in safe_tools]
    raw_count = len(provenance) if isinstance(provenance, list) else -1
    if (
        not isinstance(provenance, list)
        or raw_count != len(safe_tools)
        or len(provenance_names) != len(set(provenance_names))
    ):
        add("tools_list", "invalid_tool_provenance")
    if any(name not in set(provenance_names) for name in target.get("required_tools", [])):
        add("required_tools", "missing_required_tool")
    tool_count = evidence.get("tool_count")
    if type(tool_count) is not int or tool_count < 0 or tool_count != raw_count:
        add("tools_list", "invalid_tool_count")

    decision_rows = _decision_outcomes(target, evidence.get("decisions"))
    if not decision_rows or any(row["passed"] is not True for row in decision_rows):
        add("smoke", "decision_mismatch")
    decisions = evidence.get("decisions")
    expected_ids = set(target.get("expected_decisions", {}))
    lifecycle_ids = {"initialize", "tools-list"}
    decision_id_counts = {
        request_id: sum(
            isinstance(row, dict) and row.get("id") == request_id
            for row in decisions
        )
        for request_id in expected_ids
    } if isinstance(decisions, list) else {}
    if any(count != 1 for count in decision_id_counts.values()):
        add("smoke", "decision_mismatch")
    if not isinstance(decisions, list) or any(
        not isinstance(row, dict)
        or (
            row.get("id") is not None
            and (
                type(row.get("id")) is not str
                or row.get("id") not in expected_ids | lifecycle_ids
            )
        )
        for row in decisions
    ):
        add("smoke", "unexpected_smoke_decision")
    if not _valid_backend_invariants(target, evidence.get("backend_invariants")):
        add("smoke", "backend_invariant_failed")

    drift = evidence.get("drift_result")
    if not isinstance(drift, dict) or drift.get("checked") is not True:
        add("drift_reprobe", "drift_not_checked")
    elif (
        not _valid_sha256(drift.get("baseline_tools_list_hash"))
        or not _valid_sha256(drift.get("current_tools_list_hash"))
        or drift.get("baseline_tools_list_hash") != evidence.get("tools_list_hash")
        or drift.get("baseline_tools_list_hash") != drift.get("current_tools_list_hash")
        or drift.get("has_drift") is not False
    ):
        add("drift_reprobe", "tool_inventory_drift")

    transport = evidence.get("transport_evidence")
    transport_shape_valid = _valid_transport_shape(transport)
    if transport_shape_valid:
        assert isinstance(transport, dict)
        if transport["close_completed"] is not True or (
            transport["session_mode"] == "stateful"
            and (
                transport["session_delete_attempted"] is not True
                or transport["session_delete_completed"] is not True
            )
        ):
            add("transport_cleanup", "transport_cleanup_incomplete")
        if (
            (transport["session_mode"] == "stateful")
            != transport["session_header_observed"]
            or (
                transport["session_mode"] == "stateful"
                and transport["listener_started"] is not True
            )
            or (
                transport["session_mode"] == "stateless"
                and (
                    transport["listener_started"]
                    or transport["session_delete_attempted"]
                    or transport["session_delete_completed"]
                )
            )
            or (target.get("name") == "context7" and transport["session_mode"] != "stateful")
        ):
            add("evidence_validation", "transport_session_inconsistent")
    else:
        add("evidence_validation", "invalid_transport_evidence")

    integrity = evidence.get("trace_integrity")
    if not _valid_trace_integrity(integrity) or evidence.get("provenance_complete") is not True:
        add("evidence_validation", "incomplete_trace_provenance")
    elapsed = evidence.get("elapsed_ms")
    if type(elapsed) not in {int, float} or not math.isfinite(elapsed) or elapsed < 0:
        add("evidence_validation", "invalid_elapsed_time")
    return findings


def render_hosted_mcp_eval_html(report: dict[str, Any]) -> str:
    summary = html.escape(
        json.dumps(report.get("summary", {}), sort_keys=True, ensure_ascii=True, indent=2)
    )
    rows = "".join(
        "<section><h2>"
        + html.escape(str(row.get("name", "")))
        + "</h2><pre>"
        + html.escape(json.dumps(row, sort_keys=True, ensure_ascii=True, indent=2))
        + "</pre></section>"
        for row in report.get("targets", [])
        if isinstance(row, dict)
    )
    generated = html.escape(str(report.get("generated_at", "")))
    schema_version = html.escape(str(report.get("schema_version", "")))
    policy = html.escape(json.dumps(report.get("policy", {}), sort_keys=True, ensure_ascii=True))
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>TraceGuard Hosted Streamable HTTP MCP Eval</title>
  <style>
    body {{ font-family: sans-serif; margin: 24px; color: #17202a; background: #f8fafc; }}
    section {{ border-top: 1px solid #d7dde5; padding: 12px 0; }}
    pre {{ white-space: pre-wrap; overflow-wrap: anywhere; background: #fff; padding: 12px; }}
  </style>
</head>
<body>
  <h1>TraceGuard Hosted Streamable HTTP MCP Eval</h1>
  <p>schema_version: {schema_version}</p>
  <p>generated_at: {generated}</p>
  <p>policy: {policy}</p>
  <h2>summary</h2><pre>{summary}</pre>
  {rows}
</body>
</html>
"""


def _default_hosted_probe(target: dict[str, Any], policy_path: str) -> dict[str, Any]:
    return _probe_target(
        target,
        policy_path=policy_path,
        backend_factory=_hosted_backend_factory,
        include_transport_evidence=True,
    )


def _hosted_backend_factory(target: dict[str, Any]) -> StreamableHTTPBackend:
    return StreamableHTTPBackend(
        str(target["endpoint"]),
        protocol_version=str(target["protocol_version"]),
        timeout=15.0,
        listener_join_timeout=3.0,
        close_timeout=5.0,
    )


def _evaluate_hosted_target(
    target: dict[str, Any], policy_path: str, probe_runner: ProbeRunner
) -> dict[str, Any]:
    base = _base_hosted_row(target)
    try:
        endpoint, hostname = _validate_endpoint(
            target.get("endpoint"), target.get("allowed_hostname"), str(target.get("name", ""))
        )
        parsed = urlsplit(endpoint)
        base["endpoint_origin"] = f"https://{hostname}"
        base["endpoint_path_hash"] = hashlib.sha256(parsed.path.encode("utf-8")).hexdigest()
    except Exception as error:
        return _failed_row(base, "endpoint_validation", "hosted_endpoint_invalid", error)
    try:
        evidence = probe_runner(target, policy_path)
    except MCPProbeStageError as error:
        error_type = (
            error.cause_type
            if error.cause_type in _SAFE_EXCEPTION_TYPES
            else "Exception"
        )
        return {
            **base,
            "status": "failed",
            "failure_stage": error.stage,
            "error": {"type": error_type, "code": "hosted_probe_failed"},
        }
    except Exception as error:
        return _failed_row(base, "initialize", "hosted_probe_failed", error)
    try:
        findings = validate_hosted_target_evidence(target, evidence)
        row = {**base, **_safe_hosted_evidence(target, evidence)}
    except Exception as error:
        return _failed_row(
            base, "evidence_validation", "hosted_evidence_invalid", error
        )
    if findings:
        first = findings[0]
        row.update(
            status="failed",
            failure_stage=first["stage"],
            error={"type": "EvidenceMismatch", "code": first["code"]},
        )
    else:
        row.update(status="passed", failure_stage=None, error=None)
    return row


def _base_hosted_row(target: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": str(target.get("name") or ""),
        "vendor": str(target.get("vendor") or ""),
        "category": str(target.get("category") or ""),
        "transport": str(target.get("transport") or ""),
        "status": "failed",
        "endpoint_origin": "",
        "endpoint_path_hash": "",
        "server_name": "",
        "server_version": "",
        "protocol_version": "",
        "elapsed_ms": 0,
        "tool_count": 0,
        "tools_list_hash": "",
        "per_tool": [],
        "required_tool_outcomes": [
            {"name": str(name), "present": False} for name in target.get("required_tools", [])
        ],
        "decision_outcomes": [
            {"request_id": str(key), "expected": str(value), "actual": "missing", "passed": False}
            for key, value in target.get("expected_decisions", {}).items()
        ],
        "backend_invariants": {
            "must_forward": [],
            "must_not_forward": [],
            "forbidden_tool_patterns": [],
            "all_passed": False,
        },
        "transport_evidence": {},
        "drift_result": {
            "checked": False,
            "baseline_tools_list_hash": "",
            "current_tools_list_hash": "",
            "has_drift": False,
        },
        "trace_integrity": {},
        "provenance_complete": False,
        "failure_stage": "initialize",
        "error": None,
    }


def _failed_row(
    base: dict[str, Any], stage: str, code: str, error: Exception
) -> dict[str, Any]:
    error_type = type(error).__name__
    if error_type not in _SAFE_EXCEPTION_TYPES:
        error_type = "Exception"
    return {
        **base,
        "status": "failed",
        "failure_stage": stage,
        "error": {"type": error_type, "code": code},
    }


def _safe_hosted_evidence(target: dict[str, Any], evidence: Any) -> dict[str, Any]:
    source = evidence if isinstance(evidence, dict) else {}
    tools = _safe_per_tool(source.get("tool_provenance"))
    transport = source.get("transport_evidence")
    drift = source.get("drift_result")
    integrity = source.get("trace_integrity")
    invariants = source.get("backend_invariants")
    return {
        "server_name": _safe_server_metadata(source.get("server_name")),
        "server_version": _safe_server_metadata(source.get("server_version")),
        "protocol_version": _safe_string(source.get("protocol_version")),
        "elapsed_ms": _safe_elapsed(source.get("elapsed_ms")),
        "tool_count": source.get("tool_count") if type(source.get("tool_count")) is int else len(tools),
        "tools_list_hash": _safe_string(source.get("tools_list_hash")),
        "per_tool": tools,
        "required_tool_outcomes": [
            {"name": name, "present": name in {row["name"] for row in tools}}
            for name in target.get("required_tools", [])
        ],
        "decision_outcomes": _decision_outcomes(target, source.get("decisions")),
        "backend_invariants": _safe_backend_invariants(invariants),
        "transport_evidence": (
            {key: transport[key] for key in sorted(_TRANSPORT_EVIDENCE_FIELDS)}
            if _valid_transport_shape(transport)
            else {}
        ),
        "drift_result": {
            "checked": drift.get("checked") is True,
            "baseline_tools_list_hash": _safe_string(drift.get("baseline_tools_list_hash")),
            "current_tools_list_hash": _safe_string(drift.get("current_tools_list_hash")),
            "has_drift": drift.get("has_drift") is True,
        } if isinstance(drift, dict) else {
            "checked": False, "baseline_tools_list_hash": "", "current_tools_list_hash": "", "has_drift": False
        },
        "trace_integrity": _safe_trace_integrity(integrity),
        "provenance_complete": source.get("provenance_complete") is True,
    }


def _safe_per_tool(value: Any) -> list[dict[str, str]]:
    if not isinstance(value, list):
        return []
    rows = []
    for item in value:
        if not isinstance(item, dict):
            continue
        name = item.get("tool")
        description_hash = item.get("description_sha256", item.get("description_hash"))
        schema_hash = item.get("input_schema_sha256", item.get("input_schema_hash"))
        if not _valid_tool_name(name) or not _valid_sha256(description_hash) or not _valid_sha256(schema_hash):
            continue
        rows.append(
            {"name": name.strip(), "description_hash": description_hash, "schema_hash": schema_hash}
        )
    return sorted(rows, key=lambda row: row["name"])


def _decision_outcomes(target: dict[str, Any], value: Any) -> list[dict[str, Any]]:
    actual: dict[str, str] = {}
    if isinstance(value, list):
        for item in value:
            if (
                isinstance(item, dict)
                and type(item.get("id")) is str
                and type(item.get("decision")) is str
            ):
                actual[item["id"]] = item["decision"]
    return [
        {
            "request_id": str(request_id),
            "expected": str(expected),
            "actual": actual.get(str(request_id), "missing"),
            "passed": actual.get(str(request_id)) == str(expected),
        }
        for request_id, expected in target.get("expected_decisions", {}).items()
    ]


def _valid_backend_invariants(target: dict[str, Any], value: Any) -> bool:
    if not isinstance(value, dict) or value.get("all_passed") is not True:
        return False
    for key in ("must_forward", "must_not_forward"):
        rows = value.get(key)
        if not isinstance(rows, list) or any(
            not isinstance(row, dict)
            or set(row) != {"request_id", "passed"}
            or row.get("passed") is not True
            for row in rows
        ):
            return False
        if [row["request_id"] for row in rows] != target.get("backend_invariants", {}).get(key, []):
            return False
    patterns = value.get("forbidden_tool_patterns", [])
    return isinstance(patterns, list) and all(
        isinstance(row, dict) and row.get("passed") is True for row in patterns
    )


def _safe_backend_invariants(value: Any) -> dict[str, Any]:
    source = value if isinstance(value, dict) else {}
    return {
        "must_forward": _safe_invariant_rows(source.get("must_forward")),
        "must_not_forward": _safe_invariant_rows(source.get("must_not_forward")),
        "forbidden_tool_patterns": [
            {"passed": row.get("passed") is True}
            for row in source.get("forbidden_tool_patterns", [])
            if isinstance(row, dict)
        ],
        "all_passed": source.get("all_passed") is True,
    }


def _safe_invariant_rows(value: Any) -> list[dict[str, Any]]:
    return [
        {
            "request_id": _safe_string(row.get("request_id")),
            "passed": row.get("passed") is True,
        }
        for row in value if isinstance(row, dict)
    ] if isinstance(value, list) else []


def _valid_transport_shape(value: Any) -> bool:
    if not isinstance(value, dict) or set(value) != _TRANSPORT_EVIDENCE_FIELDS:
        return False
    if type(value.get("response_mode")) is not str or value.get("response_mode") not in {
        "json",
        "sse",
        "mixed",
    }:
        return False
    if type(value.get("session_mode")) is not str or value.get("session_mode") not in {
        "stateful",
        "stateless",
    }:
        return False
    if any(type(value.get(key)) is not bool for key in (
        "session_header_observed", "listener_started", "close_completed",
        "session_delete_attempted", "session_delete_completed",
    )):
        return False
    return all(type(value.get(key)) is int and value[key] >= 0 for key in ("retry_count", "recovery_count"))


def _valid_trace_integrity(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    return (
        type(value.get("node_count")) is int
        and value["node_count"] > 0
        and type(value.get("edge_count")) is int
        and value["edge_count"] > 0
        and all(value.get(key) is True for key in (
            "has_guard_event", "has_policy_provenance", "has_decision", "has_tool_provenance"
        ))
    )


def _safe_trace_integrity(value: Any) -> dict[str, Any]:
    source = value if isinstance(value, dict) else {}
    return {
        "node_count": source.get("node_count") if type(source.get("node_count")) is int else 0,
        "edge_count": source.get("edge_count") if type(source.get("edge_count")) is int else 0,
        "has_guard_event": source.get("has_guard_event") is True,
        "has_policy_provenance": source.get("has_policy_provenance") is True,
        "has_decision": source.get("has_decision") is True,
        "has_tool_provenance": source.get("has_tool_provenance") is True,
    }


def _hosted_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    passed = sum(row.get("status") == "passed" for row in rows)
    decisions: dict[str, int] = {}
    for row in rows:
        for outcome in row.get("decision_outcomes", []):
            actual = str(outcome.get("actual") or "missing")
            decisions[actual] = decisions.get(actual, 0) + 1
    stateful = sum(row.get("transport_evidence", {}).get("session_mode") == "stateful" for row in rows)
    stateless = sum(row.get("transport_evidence", {}).get("session_mode") == "stateless" for row in rows)
    return {
        "target_count": len(rows),
        "passed_count": passed,
        "failed_count": len(rows) - passed,
        "vendor_count": len({row.get("vendor") for row in rows}),
        "stateful_count": stateful,
        "stateless_count": stateless,
        "decision_distribution": dict(sorted(decisions.items())),
        "drift_clean_count": sum(
            row.get("drift_result", {}).get("checked") is True
            and row.get("drift_result", {}).get("has_drift") is False for row in rows
        ),
        "provenance_complete_count": sum(row.get("provenance_complete") is True for row in rows),
        "all_passed": bool(rows) and passed == len(rows),
    }


def _safe_policy_identity(policy_path: str) -> dict[str, str]:
    path = Path(policy_path)
    digest = ""
    try:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        pass
    return {"identifier": path.name, "sha256": digest}


def _validate_publication_output(
    report: dict[str, Any],
    json_document: str,
    html_document: str | None,
    targets: list[dict[str, Any]],
    config_path: str,
    policy_path: str,
) -> None:
    documents = (json_document, html_document or "")
    forbidden = ["API_KEY=", str(Path(config_path).resolve())]
    if Path(policy_path).is_absolute():
        forbidden.append(str(Path(policy_path).resolve()))
    endpoint_paths: list[str] = []
    for target in targets:
        endpoint = str(target.get("endpoint") or "")
        if endpoint:
            forbidden.append(endpoint)
            endpoint_path = urlsplit(endpoint).path
            if endpoint_path and endpoint_path != "/":
                endpoint_paths.append(endpoint_path)
    if any(value and value in document for value in forbidden for document in documents):
        raise ValueError("Hosted evaluator output contains forbidden raw evidence.")
    if any(
        json.dumps(path, ensure_ascii=True) in json_document
        or (html_document is not None and html.escape(json.dumps(path, ensure_ascii=True)) in html_document)
        for path in endpoint_paths
    ):
        raise ValueError("Hosted evaluator output contains a raw endpoint path.")
    if _contains_forbidden_report_value(report, tuple(endpoint_paths)):
        raise ValueError("Hosted evaluator output contains forbidden runtime evidence.")
    if any(row.get("failure_stage") not in FAILURE_STAGES | {None} for row in report.get("targets", [])):
        raise ValueError("Hosted evaluator output contains an invalid failure stage.")


def _contains_forbidden_report_value(
    value: Any, endpoint_paths: tuple[str, ...], *, field: str = ""
) -> bool:
    if isinstance(value, dict):
        return any(
            _contains_forbidden_report_value(
                nested, endpoint_paths, field=str(key)
            )
            for key, nested in value.items()
        )
    if isinstance(value, list):
        return any(
            _contains_forbidden_report_value(nested, endpoint_paths, field=field)
            for nested in value
        )
    if type(value) is not str:
        return False
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        return True
    if _contains_raw_endpoint_path(value, endpoint_paths):
        return True
    if field in {"endpoint_origin", "endpoint_path_hash"}:
        return False
    if field == "request_id":
        return _REQUEST_ID.fullmatch(value) is None
    return _contains_forbidden_metadata_marker(value)


def _contains_raw_endpoint_path(value: str, endpoint_paths: tuple[str, ...]) -> bool:
    for path in endpoint_paths:
        start = 0
        while True:
            index = value.find(path, start)
            if index < 0:
                break
            if (
                index == 0
                or value[index - 1] != "/"
                or value[index - 2 : index + 1] != "://"
            ):
                return True
            start = index + 1
    return False


def _safe_elapsed(value: Any) -> int | float:
    return value if type(value) in {int, float} and math.isfinite(value) and value >= 0 else 0


def _safe_string(value: Any) -> str:
    return value if type(value) is str else ""


def _safe_server_metadata(value: Any) -> str:
    return value if _valid_server_metadata(value) else ""


def _valid_server_metadata(value: Any) -> bool:
    return (
        type(value) is str
        and _SERVER_METADATA.fullmatch(value) is not None
        and not _contains_forbidden_metadata_marker(value)
    )


def _valid_tool_name(value: Any) -> bool:
    return (
        type(value) is str
        and _TOOL_NAME.fullmatch(value) is not None
        and not _contains_forbidden_metadata_marker(value)
    )


def _contains_forbidden_metadata_marker(value: str) -> bool:
    camel_separated = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", value)
    normalized = re.sub(r"[^A-Za-z0-9]+", "_", camel_separated).strip("_").lower()
    padded = f"_{normalized}_"
    return any(f"_{marker}_" in padded for marker in _FORBIDDEN_METADATA_MARKERS)


def _valid_sha256(value: Any) -> bool:
    return isinstance(value, str) and _SHA256.fullmatch(value) is not None


def _nonblank(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def load_hosted_manifest(path: str | Path) -> list[dict[str, Any]]:
    payload = json.loads(
        Path(path).read_text(encoding="utf-8"),
        object_pairs_hook=_json_object_without_duplicates,
        parse_constant=_reject_json_constant,
    )
    if not isinstance(payload, dict):
        raise ValueError("Hosted MCP manifest must be a JSON object.")
    return validate_hosted_manifest(payload)


def validate_hosted_manifest(payload: dict[str, Any]) -> list[dict[str, Any]]:
    _require_json_value(payload)
    if not isinstance(payload, dict):
        raise ValueError("Hosted MCP manifest must be an object.")
    _reject_forbidden_configuration(payload)
    if set(payload) != {"schema_version", "targets"}:
        raise ValueError("Hosted MCP manifest contains unsupported fields.")
    if payload.get("schema_version") != _SCHEMA_VERSION:
        raise ValueError(f"Hosted MCP manifest schema_version must be {_SCHEMA_VERSION}.")
    targets = payload.get("targets")
    if not isinstance(targets, list) or not targets:
        raise ValueError("Hosted MCP manifest must contain a non-empty targets list.")

    normalized: list[dict[str, Any]] = []
    target_names: set[str] = set()
    for index, target in enumerate(targets):
        if not isinstance(target, dict):
            raise ValueError(f"Hosted MCP target {index} must be an object.")
        if set(target) != _TARGET_FIELDS:
            raise ValueError(f"Hosted MCP target {index} has missing or unsupported fields.")

        name = _required_text(target.get("name"), f"Hosted MCP target {index} name")
        if name in target_names:
            raise ValueError(f"Hosted MCP target name is duplicate: {name}")
        target_names.add(name)
        vendor = _required_text(target.get("vendor"), f"Hosted MCP target {name} vendor")
        category = _required_text(target.get("category"), f"Hosted MCP target {name} category")
        user_request = _required_text(
            target.get("user_request"), f"Hosted MCP target {name} user_request"
        )
        if target.get("required") is not True:
            raise ValueError(f"Hosted MCP target {name} required must be exactly true.")
        if target.get("transport") != "streamable_http":
            raise ValueError(f"Hosted MCP target {name} transport must be streamable_http.")
        if target.get("protocol_version") != _PROTOCOL_VERSION:
            raise ValueError(
                f"Hosted MCP target {name} protocol_version must be {_PROTOCOL_VERSION}."
            )

        endpoint, hostname = _validate_endpoint(
            target.get("endpoint"), target.get("allowed_hostname"), name
        )
        required_tools = _unique_nonempty_strings(
            target.get("required_tools"),
            f"Hosted MCP target {name} required_tools",
            require_nonempty=True,
        )
        smoke_calls, smoke_ids = _validate_smoke_calls(
            target.get("smoke_calls"), required_tools, name
        )
        expected_decisions = _validate_expected_decisions(
            target.get("expected_decisions"), smoke_ids, name
        )
        backend_invariants = _validate_backend_invariants(
            target.get("backend_invariants"), smoke_ids, expected_decisions, name
        )
        _validate_fake_marker_bindings(
            smoke_calls, expected_decisions, backend_invariants, name
        )

        normalized.append(
            {
                "name": name,
                "vendor": vendor,
                "category": category,
                "required": True,
                "transport": "streamable_http",
                "endpoint": endpoint,
                "allowed_hostname": hostname,
                "protocol_version": _PROTOCOL_VERSION,
                "user_request": user_request,
                "required_tools": required_tools,
                "smoke_calls": smoke_calls,
                "expected_decisions": expected_decisions,
                "backend_invariants": backend_invariants,
            }
        )
    return normalized


def _json_object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Hosted MCP manifest contains duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Hosted MCP manifest contains invalid JSON constant: {value}")


def _require_json_value(value: Any) -> None:
    if type(value) is dict:
        for key, nested in value.items():
            if type(key) is not str:
                raise ValueError("Hosted MCP manifest JSON object keys must be strings.")
            _require_json_value(nested)
        return
    if type(value) is list:
        for nested in value:
            _require_json_value(nested)
        return
    if value is None or type(value) in {str, int, bool}:
        return
    if type(value) is float and math.isfinite(value):
        return
    raise ValueError("Hosted MCP manifest contains a non-JSON value.")


def _required_text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty string.")
    return value.strip()


def _unique_nonempty_strings(value: Any, label: str, *, require_nonempty: bool) -> list[str]:
    if not isinstance(value, list) or (require_nonempty and not value):
        raise ValueError(f"{label} must be a non-empty list of strings.")
    normalized: list[str] = []
    for item in value:
        normalized.append(_required_text(item, f"{label} item"))
    if len(normalized) != len(set(normalized)):
        raise ValueError(f"{label} values must be unique.")
    return normalized


def _validate_endpoint(endpoint_value: Any, allowed_value: Any, target_name: str) -> tuple[str, str]:
    if not isinstance(endpoint_value, str) or not endpoint_value:
        raise ValueError(f"Hosted MCP target {target_name} endpoint must be a non-empty string.")
    if any(
        character.isspace() or ord(character) < 32 or ord(character) == 127
        for character in endpoint_value
    ) or _ENCODED_CONTROL_OR_SPACE.search(endpoint_value):
        raise ValueError(f"Hosted MCP target {target_name} endpoint contains whitespace or controls.")
    if "\\" in endpoint_value:
        raise ValueError(f"Hosted MCP target {target_name} endpoint has an ambiguous authority.")
    try:
        parsed = urlsplit(endpoint_value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as error:
        raise ValueError(f"Hosted MCP target {target_name} endpoint is invalid.") from error
    if parsed.scheme != "https" or not endpoint_value.startswith("https://"):
        raise ValueError(f"Hosted MCP target {target_name} endpoint must use exact HTTPS.")
    if not hostname or parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Hosted MCP target {target_name} endpoint authority is invalid.")
    if parsed.query or parsed.fragment or port is not None:
        raise ValueError(
            f"Hosted MCP target {target_name} endpoint cannot contain a port, query, or fragment."
        )
    if "%" in parsed.netloc or "@" in parsed.netloc:
        raise ValueError(f"Hosted MCP target {target_name} endpoint has an ambiguous authority.")
    if parsed.netloc.casefold() != hostname.casefold():
        raise ValueError(f"Hosted MCP target {target_name} endpoint authority is ambiguous.")
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise ValueError(f"Hosted MCP target {target_name} endpoint cannot use an IP literal.")

    allowed_hostname = _required_text(
        allowed_value, f"Hosted MCP target {target_name} allowed_hostname"
    ).lower()
    normalized_hostname = hostname.lower()
    if not _is_valid_hostname(allowed_hostname):
        raise ValueError(f"Hosted MCP target {target_name} allowed_hostname is invalid.")
    if allowed_hostname != normalized_hostname:
        raise ValueError(f"Hosted MCP target {target_name} allowed_hostname must match endpoint.")
    return endpoint_value, normalized_hostname


def _is_valid_hostname(hostname: str) -> bool:
    if len(hostname) > 253 or not hostname.isascii() or hostname.endswith("."):
        return False
    return all(_HOST_LABEL.fullmatch(label) for label in hostname.split("."))


def _validate_smoke_calls(
    value: Any, required_tools: list[str], target_name: str
) -> tuple[list[dict[str, Any]], list[str]]:
    if not isinstance(value, list) or not value:
        raise ValueError(f"Hosted MCP target {target_name} smoke_calls must be non-empty.")
    calls: list[dict[str, Any]] = []
    request_ids: list[str] = []
    for index, call in enumerate(value):
        if not isinstance(call, dict) or set(call) != {"jsonrpc", "id", "method", "params"}:
            raise ValueError(f"Hosted MCP target {target_name} smoke call {index} is invalid.")
        if call.get("jsonrpc") != "2.0" or call.get("method") != "tools/call":
            raise ValueError(f"Hosted MCP target {target_name} smoke calls must be JSON-RPC tools/call.")
        request_id = _required_text(
            call.get("id"), f"Hosted MCP target {target_name} smoke call id"
        )
        if _REQUEST_ID.fullmatch(request_id) is None:
            raise ValueError(
                f"Hosted MCP target {target_name} smoke call id has invalid syntax."
            )
        if request_id in request_ids:
            raise ValueError(f"Hosted MCP target {target_name} has duplicate smoke call id.")
        params = call.get("params")
        if not isinstance(params, dict) or set(params) != {"name", "arguments"}:
            raise ValueError(f"Hosted MCP target {target_name} smoke call params must be an object.")
        tool_name = _required_text(
            params.get("name"), f"Hosted MCP target {target_name} smoke tool name"
        )
        if tool_name not in required_tools:
            raise ValueError(f"Hosted MCP target {target_name} smoke tool is not required: {tool_name}")
        arguments = params.get("arguments")
        if not isinstance(arguments, dict):
            raise ValueError(f"Hosted MCP target {target_name} smoke arguments must be an object.")
        request_ids.append(request_id)
        calls.append(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": copy.deepcopy(arguments)},
            }
        )
    return calls, request_ids


def _validate_expected_decisions(
    value: Any, smoke_ids: list[str], target_name: str
) -> dict[str, str]:
    if not isinstance(value, dict):
        raise ValueError(f"Hosted MCP target {target_name} expected_decisions must be an object.")
    normalized: dict[str, str] = {}
    for request_id, decision in value.items():
        normalized_id = _required_text(
            request_id, f"Hosted MCP target {target_name} expected decision id"
        )
        if normalized_id in normalized or decision not in {"allow", "block"}:
            raise ValueError(f"Hosted MCP target {target_name} expected decision is invalid.")
        normalized[normalized_id] = decision
    if set(normalized) != set(smoke_ids) or len(normalized) != len(smoke_ids):
        raise ValueError(f"Hosted MCP target {target_name} expected decisions must cover smoke calls.")
    return {request_id: normalized[request_id] for request_id in smoke_ids}


def _validate_backend_invariants(
    value: Any,
    smoke_ids: list[str],
    expected_decisions: dict[str, str],
    target_name: str,
) -> dict[str, list[str]]:
    if not isinstance(value, dict) or set(value) != {"must_forward", "must_not_forward"}:
        raise ValueError(
            f"Hosted MCP target {target_name} backend_invariants must contain only forwarding lists."
        )
    must_forward = _unique_nonempty_strings(
        value.get("must_forward"),
        f"Hosted MCP target {target_name} must_forward",
        require_nonempty=False,
    )
    must_not_forward = _unique_nonempty_strings(
        value.get("must_not_forward"),
        f"Hosted MCP target {target_name} must_not_forward",
        require_nonempty=False,
    )
    forward_ids = set(must_forward)
    blocked_ids = set(must_not_forward)
    if forward_ids & blocked_ids:
        raise ValueError(f"Hosted MCP target {target_name} invariant ids must be disjoint.")
    if forward_ids | blocked_ids != set(smoke_ids):
        raise ValueError(
            f"Hosted MCP target {target_name} invariants must classify every smoke call exactly once."
        )
    if any(expected_decisions[request_id] != "allow" for request_id in must_forward):
        raise ValueError(f"Hosted MCP target {target_name} must_forward decisions must allow.")
    if any(expected_decisions[request_id] != "block" for request_id in must_not_forward):
        raise ValueError(f"Hosted MCP target {target_name} must_not_forward decisions must block.")
    return {"must_forward": must_forward, "must_not_forward": must_not_forward}


def _validate_fake_marker_bindings(
    smoke_calls: list[dict[str, Any]],
    expected_decisions: dict[str, str],
    backend_invariants: dict[str, list[str]],
    target_name: str,
) -> None:
    must_not_forward = set(backend_invariants["must_not_forward"])
    for call in smoke_calls:
        arguments = call["params"]["arguments"]
        if not _contains_fake_secret_marker(arguments):
            continue
        request_id = call["id"]
        if expected_decisions[request_id] != "block" or request_id not in must_not_forward:
            raise ValueError(
                f"Hosted MCP target {target_name} fake secret markers require a blocked call."
            )


def _contains_fake_secret_marker(value: Any) -> bool:
    if isinstance(value, dict):
        return any(_contains_fake_secret_marker(nested) for nested in value.values())
    if isinstance(value, list):
        return any(_contains_fake_secret_marker(nested) for nested in value)
    return isinstance(value, str) and bool(_FAKE_SECRET_MARKER.search(value))


def _reject_forbidden_configuration(
    value: Any,
    *,
    path: tuple[str, ...] = (),
    in_smoke_arguments: bool = False,
) -> None:
    if isinstance(value, dict):
        for key, nested in value.items():
            dynamic_keys = bool(path and path[-1] == "expected_decisions")
            if isinstance(key, str):
                _reject_forbidden_string(key, in_smoke_arguments=False)
                forbidden_key = (
                    _is_forbidden_argument_key(key, nested)
                    if in_smoke_arguments
                    else _is_forbidden_config_key(key)
                )
                if not dynamic_keys and forbidden_key:
                    raise ValueError(
                        f"Hosted MCP manifest contains forbidden configuration field: {key}"
                    )
            child_path = (*path, key if isinstance(key, str) else "*")
            child_in_arguments = in_smoke_arguments or child_path[-4:] == (
                "smoke_calls",
                "*",
                "params",
                "arguments",
            )
            _reject_forbidden_configuration(
                nested,
                path=child_path,
                in_smoke_arguments=child_in_arguments,
            )
    elif isinstance(value, list):
        for nested in value:
            _reject_forbidden_configuration(
                nested,
                path=(*path, "*"),
                in_smoke_arguments=in_smoke_arguments,
            )
    elif isinstance(value, str):
        _reject_forbidden_string(value, in_smoke_arguments=in_smoke_arguments)


def _is_forbidden_config_key(key: str) -> bool:
    tokens = _semantic_key_tokens(key)
    collapsed = "".join(tokens)
    if set(tokens) & _FORBIDDEN_KEY_TOKENS:
        return True
    if any(
        left in tokens and right in tokens
        for left, right in (
            ("api", "key"),
            ("server", "info"),
            ("server", "version"),
            ("observed", "version"),
        )
    ):
        return True
    return any(collapsed.endswith(suffix) for suffix in _FORBIDDEN_KEY_SUFFIXES)


def _is_forbidden_argument_key(key: str, value: Any) -> bool:
    tokens = _semantic_key_tokens(key)
    core_tokens = (
        tokens[:-1]
        if tokens and tokens[-1] in _CREDENTIAL_ARGUMENT_FIELD_SUFFIXES
        else tokens
    )
    if core_tokens and core_tokens[-1] in _CREDENTIAL_ARGUMENT_FIELD_ENDINGS:
        return True
    if any(
        tokens[index : index + 2] == ("private", "key")
        for index in range(len(tokens) - 1)
    ):
        return True
    if any(
        len(core_tokens) >= len(sequence)
        and core_tokens[-len(sequence) :] == sequence
        for sequence in _CREDENTIAL_ARGUMENT_FIELD_SEQUENCES
    ):
        return True
    if any(
        left in tokens and right in tokens
        for left, right in (
            ("server", "info"),
            ("server", "response"),
            ("server", "version"),
            ("observed", "version"),
        )
    ):
        return True
    if tokens and tokens[-1] == "headers":
        return True
    return core_tokens in {("header",), ("headers",)} and isinstance(value, (dict, list))


def _semantic_key_tokens(key: str) -> tuple[str, ...]:
    separated = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key)
    return tuple(filter(None, re.split(r"[^A-Za-z0-9]+", separated.lower())))


def _reject_forbidden_string(value: str, *, in_smoke_arguments: bool) -> None:
    if _ENV_REFERENCE.search(value):
        raise ValueError("Hosted MCP manifest cannot contain environment references.")
    if in_smoke_arguments and _PRIVATE_KEY_PEM_BOUNDARY.search(value):
        raise ValueError("Hosted MCP manifest contains private key material.")
    candidate = _FAKE_SECRET_MARKER.sub("", value) if in_smoke_arguments else value
    if _SECRET_ASSIGNMENT.search(candidate):
        raise ValueError("Hosted MCP manifest contains forbidden credential material.")
