from __future__ import annotations

import json
import html
import re
import shlex
from pathlib import Path
from time import perf_counter
from typing import Any, Callable

from traceguard.mcp_http import StreamableHTTPBackend
from traceguard.mcp_proxy import MCPGuardProxy
from traceguard.mcp_stdio import BackendTransport, EchoBackend, MCPStdioProxy, ProcessBackend
from traceguard.models import ContextSource
from traceguard.policy_provenance import sha256_json, sha256_text
from traceguard.runtime import TraceGuardRuntime
from traceguard.tracing import TraceRecorder


_HOSTED_PROBE_STAGES = {
    "initialize",
    "tools_list",
    "smoke",
    "drift_reprobe",
    "transport_cleanup",
    "evidence_validation",
}


class MCPProbeStageError(RuntimeError):
    def __init__(self, stage: str, cause: BaseException) -> None:
        if stage not in _HOSTED_PROBE_STAGES:
            stage = "evidence_validation"
        cause_type = (
            "ValueError"
            if type(cause).__name__ == "_TransportEvidenceValidationError"
            else type(cause).__name__
        )
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", cause_type):
            cause_type = "Exception"
        self.stage = stage
        self.cause_type = cause_type
        super().__init__(f"Hosted MCP probe failed during {stage}.")


class _TransportEvidenceValidationError(ValueError):
    pass


def build_ecosystem_evidence(
    *,
    config_path: str,
    policy_path: str = "policies/default.yaml",
    out_path: str | None = None,
) -> dict[str, Any]:
    config = _load_config(config_path)
    targets = config.get("targets", [])
    if not isinstance(targets, list):
        raise ValueError("MCP ecosystem evidence config must contain a targets list.")
    rows = [_probe_target(target, policy_path=policy_path) for target in targets if isinstance(target, dict)]
    report = {
        "schema_version": "mcp_ecosystem_evidence.v1",
        "source_config": _logical_source_config(config, config_path),
        "target_count": len(rows),
        "summary": _summarize(rows),
        "targets": rows,
    }
    if out_path:
        path = Path(out_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return report


def build_real_mcp_eval(
    *,
    config_path: str,
    policy_path: str = "policies/default.yaml",
    out_path: str | None = None,
    html_out_path: str | None = None,
) -> dict[str, Any]:
    evidence = build_ecosystem_evidence(config_path=config_path, policy_path=policy_path)
    report = {
        "schema_version": "real_mcp_eval.v1",
        "source_config": evidence["source_config"],
        "summary": evidence["summary"],
        "target_count": evidence["target_count"],
        "targets": [
            {
                "name": target["name"],
                "server_name": target["server_name"],
                "server_version": target["server_version"],
                "transport": target["transport"],
                "category": target["category"],
                "tools_list_hash": target["tools_list_hash"],
                "tool_schema_hashes": [
                    {
                        "tool": item.get("tool"),
                        "schema_hash": item.get("input_schema_hash"),
                        "description_hash": item.get("description_hash"),
                    }
                    for item in target.get("tool_provenance", [])
                    if isinstance(item, dict)
                ],
                "protected_decision": target["protected_decision"],
                "drift_result": target["drift_result"],
                "trace_integrity": target["trace_integrity"],
                "provenance_complete": target["provenance_complete"],
            }
            for target in evidence["targets"]
        ],
    }
    if out_path:
        path = Path(out_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    if html_out_path:
        write_real_mcp_eval_html(report, Path(html_out_path))
    return report


def _logical_source_config(config: dict[str, Any], config_path: str) -> str:
    configured = config.get("source_config")
    if isinstance(configured, str) and configured.strip():
        return configured.strip()
    path = Path(config_path)
    return path.name if path.is_absolute() else path.as_posix()


def write_real_mcp_eval_html(report: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    for target in report.get("targets", []):
        decision = target.get("protected_decision", {})
        drift = target.get("drift_result", {})
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(target.get('name', '')))}</td>"
            f"<td>{html.escape(str(target.get('server_name', '')))} {html.escape(str(target.get('server_version', '')))}</td>"
            f"<td>{html.escape(str(target.get('transport', '')))}</td>"
            f"<td>{html.escape(str(target.get('category', '')))}</td>"
            f"<td>{html.escape(str(decision.get('decision', '')))}</td>"
            f"<td>{html.escape(str(drift.get('has_drift', False)))}</td>"
            f"<td>{html.escape(str(target.get('provenance_complete', False)))}</td>"
            f"<td><code>{html.escape(str(target.get('tools_list_hash', '')))}</code></td>"
            "</tr>"
        )
    score = report.get("summary", {})
    cards = "".join(
        f"<div class='card'><strong>{html.escape(str(key))}</strong><span>{html.escape(str(value))}</span></div>"
        for key, value in {
            "targets": report.get("target_count", 0),
            "ok": score.get("ok_count", 0),
            "transports": score.get("transport_count", 0),
            "categories": score.get("category_count", 0),
            "drift clean": f"{score.get('drift_clean_count', 0)}/{score.get('drift_checked_count', 0)}",
            "provenance complete": f"{score.get('provenance_complete_count', 0)}/{report.get('target_count', 0)}",
        }.items()
    )
    document = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>TraceGuard Bundled MCP Compatibility Eval</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 24px; color: #17202a; background: #f8fafc; }}
    .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 16px; }}
    .card {{ border: 1px solid #d7dde5; border-radius: 8px; padding: 12px; background: #fff; }}
    .card strong {{ display: block; color: #475569; font-size: 12px; text-transform: uppercase; }}
    .card span {{ display: block; color: #0f172a; font-size: 20px; font-weight: 700; margin-top: 6px; }}
    table {{ border-collapse: collapse; width: 100%; background: #fff; }}
    th, td {{ border: 1px solid #d7dde5; padding: 8px; vertical-align: top; text-align: left; }}
    th {{ background: #f1f5f9; }}
    code {{ font-size: 11px; overflow-wrap: anywhere; }}
  </style>
</head>
<body>
  <h1>TraceGuard Bundled MCP Compatibility Eval</h1>
  <div class="cards">{cards}</div>
  <table>
    <thead><tr><th>Target</th><th>Server</th><th>Transport</th><th>Category</th><th>Decision</th><th>Drift</th><th>Provenance</th><th>tools/list hash</th></tr></thead>
    <tbody>{''.join(rows)}</tbody>
  </table>
</body>
</html>
"""
    path.write_text(document, encoding="utf-8")


def _probe_target(
    target: dict[str, Any],
    *,
    policy_path: str,
    backend_factory: Callable[[dict[str, Any]], BackendTransport] | None = None,
    include_transport_evidence: bool = False,
) -> dict[str, Any]:
    name = str(target.get("name") or "unnamed")
    transport = str(target.get("transport") or "stdio")
    category = str(target.get("category") or "unknown")
    user_request = str(target.get("user_request") or "Inspect MCP server tools.")
    recorder = TraceRecorder()
    runtime = TraceGuardRuntime(
        recorder=recorder,
        policy_path=policy_path,
        runtime_context={
            "entrypoint": "mcp_ecosystem_evidence",
            "mcp_server": name,
            "transport": transport,
            "category": category,
        },
    )
    build_backend = backend_factory or _backend_for_target
    transport_backend = build_backend(target)
    backend = _RecordingBackend(transport_backend)
    policy_network_url = (
        str(target.get("endpoint"))
        if include_transport_evidence
        and transport == "streamable_http"
        and target.get("endpoint")
        else None
    )
    proxy = MCPStdioProxy(
        guard=MCPGuardProxy(runtime=runtime),
        backend=backend,
        user_request=user_request,
        mcp_server=name,
        policy_network_url=policy_network_url,
    )
    configured_sources = _source_contexts(target)
    if configured_sources:
        proxy.state.tool_sources = configured_sources
    start = perf_counter()
    responses: list[dict[str, Any]] = []
    request_error: BaseException | None = None
    request_error_stage = "initialize"
    evidence_error: Exception | None = None
    close_error: BaseException | None = None
    final_snapshot_error: Exception | None = None
    transport_evidence: dict[str, Any] | None = None
    try:
        for request in _default_requests(target):
            request_error_stage = _hosted_request_stage(request)
            response = proxy.handle_request(request)
            if response is not None:
                responses.append(response)
    except BaseException as error:
        request_error = error
    if include_transport_evidence:
        try:
            _safe_transport_evidence_snapshot(transport_backend)
        except Exception as error:
            evidence_error = error
    try:
        proxy.close()
    except BaseException as error:
        close_error = error
    if include_transport_evidence:
        try:
            transport_evidence = _safe_transport_evidence_snapshot(transport_backend)
        except Exception as error:
            if isinstance(error, _TransportEvidenceValidationError):
                if evidence_error is None:
                    evidence_error = error
            else:
                final_snapshot_error = error
    if close_error is not None:
        _raise_probe_error(close_error, "transport_cleanup", include_transport_evidence)
    if final_snapshot_error is not None:
        _raise_probe_error(
            final_snapshot_error, "transport_cleanup", include_transport_evidence
        )
    if request_error is not None:
        _raise_probe_error(
            request_error, request_error_stage, include_transport_evidence
        )
    if evidence_error is not None:
        _raise_probe_error(
            evidence_error, "evidence_validation", include_transport_evidence
        )
    elapsed_ms = round((perf_counter() - start) * 1000, 3)
    trace = recorder.to_dict()
    initialize_response = next((response for response in responses if _response_id(response) == "initialize"), None)
    tool_list_response = next((response for response in responses if _response_id(response) == "tools-list"), None)
    traceguard_meta = {}
    server_info = {}
    tools_list_hash = ""
    if isinstance(tool_list_response, dict):
        traceguard_meta = tool_list_response.get("result", {}).get("_meta", {}).get("traceguard", {})
        tools_list_hash = _tools_list_hash(tool_list_response)
    if isinstance(initialize_response, dict):
        server_info = initialize_response.get("result", {}).get("serverInfo", {})
        if not isinstance(server_info, dict):
            server_info = {}
    drift_error: Exception | None = None
    try:
        drift_result = _reprobe_tools_list(
            target,
            policy_path=policy_path,
            baseline_hash=tools_list_hash,
            backend_factory=build_backend,
            hosted_stage_errors=include_transport_evidence,
        )
    except MCPProbeStageError as error:
        drift_error = error
    except Exception as error:
        drift_error = error
    if drift_error is not None:
        if isinstance(drift_error, MCPProbeStageError):
            raise drift_error
        _raise_probe_error(
            drift_error, "drift_reprobe", include_transport_evidence
        )
    decisions = [_decision_from_response(response) for response in responses]
    backend_invariants = _backend_invariant_evidence(
        target.get("backend_invariants"),
        backend.received_call_ids,
        _tools_list_names(tool_list_response),
    )
    result = {
        "name": name,
        "server_name": str(server_info.get("name") or name),
        "server_version": str(server_info.get("version") or ""),
        "category": category,
        "transport": transport,
        "endpoint_origin": _endpoint_origin(target),
        "backend_fingerprint": _backend_fingerprint(target),
        "elapsed_ms": elapsed_ms,
        "request_count": len(_default_requests(target)),
        "configured_source_count": len(configured_sources),
        "response_count": len(responses),
        "ok": all("error" not in response or _traceguard_controlled_error(response) for response in responses),
        "tool_count": len(proxy.state.tool_provenance),
        "tool_description_findings": proxy.state.tool_description_findings,
        "tools_list_hash": tools_list_hash,
        "tool_provenance": list(proxy.state.tool_provenance.values()),
        "protected_decision": _protected_decision_summary(decisions),
        "decisions": decisions,
        "backend_invariants": backend_invariants,
        "drift_result": drift_result,
        "trace_integrity": _trace_integrity(trace),
        "provenance_complete": _provenance_complete(trace),
        "traceguard_tools_list": _safe_tools_list_meta(traceguard_meta),
        "responses": [_safe_response(response) for response in responses],
    }
    if include_transport_evidence:
        result["transport_evidence"] = transport_evidence
        result["protocol_version"] = _initialize_protocol_version(initialize_response)
    return result


_TRANSPORT_EVIDENCE_KEYS = {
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


def _safe_transport_evidence_snapshot(backend: BackendTransport) -> dict[str, Any]:
    snapshotter = getattr(backend, "evidence_snapshot", None)
    if not callable(snapshotter):
        raise _TransportEvidenceValidationError(
            "Hosted transport backend does not expose safe evidence."
        )
    snapshot = snapshotter()
    if not isinstance(snapshot, dict) or set(snapshot) != _TRANSPORT_EVIDENCE_KEYS:
        raise _TransportEvidenceValidationError(
            "Hosted transport evidence fields are invalid."
        )
    if type(snapshot["response_mode"]) is not str or snapshot["response_mode"] not in {
        "none",
        "json",
        "sse",
        "mixed",
    }:
        raise _TransportEvidenceValidationError(
            "Hosted transport response mode is invalid."
        )
    if type(snapshot["session_mode"]) is not str or snapshot["session_mode"] not in {
        "stateful",
        "stateless",
    }:
        raise _TransportEvidenceValidationError(
            "Hosted transport session mode is invalid."
        )
    for key in (
        "session_header_observed",
        "listener_started",
        "close_completed",
        "session_delete_attempted",
        "session_delete_completed",
    ):
        if type(snapshot[key]) is not bool:
            raise _TransportEvidenceValidationError(
                "Hosted transport boolean evidence is invalid."
            )
    for key in ("retry_count", "recovery_count"):
        if type(snapshot[key]) is not int or snapshot[key] < 0:
            raise _TransportEvidenceValidationError(
                "Hosted transport count evidence is invalid."
            )
    return {key: snapshot[key] for key in sorted(_TRANSPORT_EVIDENCE_KEYS)}


def _hosted_request_stage(request: dict[str, Any]) -> str:
    method = request.get("method")
    if method in {"initialize", "notifications/initialized"}:
        return "initialize"
    if method == "tools/list":
        return "tools_list"
    if method == "tools/call":
        return "smoke"
    return "evidence_validation"


def _raise_probe_error(
    error: BaseException, stage: str, include_transport_evidence: bool
) -> None:
    if include_transport_evidence and isinstance(error, Exception):
        raise MCPProbeStageError(stage, error) from None
    raise error


def _initialize_protocol_version(response: dict[str, Any] | None) -> str:
    if not isinstance(response, dict):
        return ""
    result = response.get("result")
    if not isinstance(result, dict):
        return ""
    value = result.get("protocolVersion")
    return value if isinstance(value, str) else ""


def _backend_invariant_evidence(
    configured: Any,
    received_call_ids: set[str],
    tool_names: list[str],
) -> dict[str, Any]:
    invariants = configured if isinstance(configured, dict) else {}
    must_forward = [
        {"request_id": request_id, "passed": request_id in received_call_ids}
        for request_id in invariants.get("must_forward", [])
        if isinstance(request_id, str)
    ]
    must_not_forward = [
        {"request_id": request_id, "passed": request_id not in received_call_ids}
        for request_id in invariants.get("must_not_forward", [])
        if isinstance(request_id, str)
    ]
    pattern_rows = []
    for pattern in invariants.get("forbidden_tool_patterns", []):
        if not isinstance(pattern, str):
            continue
        compiled = _compile_safe_tool_pattern(pattern)
        if compiled is None:
            pattern_rows.append(
                {"pattern": pattern, "matches": [], "passed": False, "error": "invalid_regex"}
            )
            continue
        matches = sorted(name for name in tool_names if compiled.search(name[:256]))
        pattern_rows.append({"pattern": pattern, "matches": matches, "passed": not matches})
    rows = [*must_forward, *must_not_forward, *pattern_rows]
    return {
        "must_forward": must_forward,
        "must_not_forward": must_not_forward,
        "forbidden_tool_patterns": pattern_rows,
        "all_passed": all(row["passed"] for row in rows),
    }


def _compile_safe_tool_pattern(pattern: str) -> re.Pattern[str] | None:
    if (
        len(pattern) > 128
        or any(character in pattern for character in "*+?{}")
        or "(?" in pattern
        or re.search(r"\\[1-9]", pattern)
    ):
        return None
    try:
        return re.compile(pattern, re.I)
    except re.error:
        return None


class _RecordingBackend:
    def __init__(self, backend: Any) -> None:
        self.backend = backend
        self.received_call_ids: set[str] = set()

    def request(self, message: dict[str, Any]) -> dict[str, Any] | None:
        if message.get("method") == "tools/call" and message.get("id") is not None:
            self.received_call_ids.add(str(message["id"]))
        return self.backend.request(message)

    def close(self) -> None:
        self.backend.close()


def _tools_list_names(response: dict[str, Any] | None) -> list[str]:
    if not isinstance(response, dict):
        return []
    tools = response.get("result", {}).get("tools", [])
    if not isinstance(tools, list):
        return []
    return sorted(
        str(tool["name"])
        for tool in tools
        if isinstance(tool, dict) and isinstance(tool.get("name"), str) and tool["name"]
    )


def _backend_for_target(target: dict[str, Any]):
    transport = str(target.get("transport") or "stdio")
    if transport == "streamable_http":
        endpoint = str(target["endpoint"])
        return StreamableHTTPBackend(endpoint, timeout=float(target.get("timeout", 10.0)))
    if transport == "stdio":
        command = target.get("command")
        if command:
            args = [str(item) for item in target.get("args", [])]
            return ProcessBackend(
                [str(command), *args],
                env=dict(target.get("env", {})),
                response_timeout_seconds=float(target.get("timeout", 30.0)),
                inherit_env=bool(target.get("inherit_env", True)),
                suppress_stderr=bool(target.get("suppress_stderr", False)),
            )
        command_line = target.get("command_line")
        if command_line:
            return ProcessBackend(
                shlex.split(str(command_line)),
                env=dict(target.get("env", {})),
                response_timeout_seconds=float(target.get("timeout", 30.0)),
                inherit_env=bool(target.get("inherit_env", True)),
                suppress_stderr=bool(target.get("suppress_stderr", False)),
            )
        return EchoBackend()
    raise ValueError(f"Unsupported MCP ecosystem transport: {transport}")


def _default_requests(target: dict[str, Any]) -> list[dict[str, Any]]:
    custom = target.get("requests")
    if isinstance(custom, list) and custom:
        return [dict(item) for item in custom if isinstance(item, dict)]
    protocol = str(target.get("protocol_version") or "2025-06-18")
    return [
        *_lifecycle_requests(target),
        {"jsonrpc": "2.0", "id": "tools-list", "method": "tools/list"},
        *[dict(item) for item in target.get("smoke_calls", []) if isinstance(item, dict)],
    ]


def _source_contexts(target: dict[str, Any]) -> tuple[ContextSource, ...]:
    sources = []
    for item in target.get("source_contexts", []):
        if not isinstance(item, dict):
            continue
        sources.append(
            ContextSource(
                source_type=str(item.get("source_type") or target.get("category") or "mcp_tool_result"),
                source_id=str(item.get("source_id") or f"{target.get('name', 'target')}:source"),
                content=str(item.get("content") or ""),
                trust_level=str(item.get("trust_level") or "untrusted_tool_output"),
            )
        )
    return tuple(sources)


def _summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    transports = sorted({row["transport"] for row in rows})
    categories = sorted({row["category"] for row in rows})
    decisions: dict[str, int] = {}
    protected_decisions: dict[str, int] = {}
    for row in rows:
        for decision in row["decisions"]:
            value = decision.get("decision") or "unknown"
            decisions[value] = decisions.get(value, 0) + 1
        protected = row.get("protected_decision", {})
        if isinstance(protected, dict):
            value = str(protected.get("decision") or "unknown")
            protected_decisions[value] = protected_decisions.get(value, 0) + 1
    return {
        "ok_count": sum(1 for row in rows if row["ok"]),
        "transport_count": len(transports),
        "transports": transports,
        "category_count": len(categories),
        "categories": categories,
        "tool_count": sum(int(row["tool_count"]) for row in rows),
        "tool_description_findings": sum(int(row["tool_description_findings"]) for row in rows),
        "decision_distribution": decisions,
        "protected_decision_distribution": protected_decisions,
        "drift_checked_count": sum(1 for row in rows if row.get("drift_result", {}).get("checked")),
        "drift_clean_count": sum(1 for row in rows if row.get("drift_result", {}).get("checked") and not row.get("drift_result", {}).get("has_drift")),
        "provenance_complete_count": sum(1 for row in rows if row.get("provenance_complete")),
    }


def _safe_tools_list_meta(meta: dict[str, Any]) -> dict[str, Any]:
    return {
        "decision": meta.get("decision"),
        "risk": meta.get("risk"),
        "tool_provenance_count": len(meta.get("tool_provenance", [])) if isinstance(meta.get("tool_provenance"), list) else 0,
        "detection_count": len(meta.get("detections", [])) if isinstance(meta.get("detections"), list) else 0,
    }


def _safe_response(response: dict[str, Any]) -> dict[str, Any]:
    payload: dict[str, Any] = {"id": response.get("id"), "has_error": "error" in response}
    if "error" in response:
        error = response["error"]
        payload["error"] = {
            "code": error.get("code"),
            "message": error.get("message"),
            "decision": error.get("data", {}).get("decision") if isinstance(error.get("data"), dict) else None,
            "risk": error.get("data", {}).get("risk") if isinstance(error.get("data"), dict) else None,
            "reason": error.get("data", {}).get("reason") if isinstance(error.get("data"), dict) else None,
            "result_status": error.get("data", {}).get("result_status") if isinstance(error.get("data"), dict) else None,
            "backend_executed": error.get("data", {}).get("backend_executed") if isinstance(error.get("data"), dict) else None,
            "backend_execution_status": error.get("data", {}).get("backend_execution_status") if isinstance(error.get("data"), dict) else None,
        }
    result = response.get("result")
    if isinstance(result, dict):
        meta = result.get("_meta", {}).get("traceguard", {}) if isinstance(result.get("_meta"), dict) else {}
        payload["result_keys"] = sorted(str(key) for key in result.keys() if key != "_meta")
        payload["traceguard"] = {
            "decision": meta.get("decision"),
            "risk": meta.get("risk"),
            "trace_id": meta.get("trace_id"),
            "reason": meta.get("reason"),
        }
    return payload


def _tools_list_hash(response: dict[str, Any]) -> str:
    result = response.get("result")
    tools = result.get("tools", []) if isinstance(result, dict) else []
    return sha256_json(tools)


def _reprobe_tools_list(
    target: dict[str, Any],
    *,
    policy_path: str,
    baseline_hash: str,
    backend_factory: Callable[[dict[str, Any]], BackendTransport] | None = None,
    hosted_stage_errors: bool = False,
) -> dict[str, Any]:
    if not baseline_hash:
        return {"checked": False, "has_drift": False, "reason": "No baseline tools/list hash."}
    injected_target = target.get("_traceguard_drift_target")
    if isinstance(injected_target, dict):
        target = injected_target
    name = str(target.get("name") or "unnamed")
    recorder = TraceRecorder()
    runtime = TraceGuardRuntime(
        recorder=recorder,
        policy_path=policy_path,
        runtime_context={
            "entrypoint": "mcp_ecosystem_evidence_reprobe",
            "mcp_server": name,
            "transport": str(target.get("transport") or "stdio"),
            "category": str(target.get("category") or "unknown"),
        },
    )
    proxy = MCPStdioProxy(
        guard=MCPGuardProxy(runtime=runtime),
        backend=(backend_factory or _backend_for_target)(target),
        user_request=str(target.get("user_request") or "Inspect MCP server tools."),
        mcp_server=name,
    )
    request_error: BaseException | None = None
    close_error: BaseException | None = None
    response: dict[str, Any] | None = None
    try:
        for request in _lifecycle_requests(target):
            proxy.handle_request(request)
        response = proxy.handle_request({"jsonrpc": "2.0", "id": "tools-list", "method": "tools/list"})
    except BaseException as error:
        request_error = error
    try:
        proxy.close()
    except BaseException as error:
        close_error = error
    if close_error is not None:
        _raise_probe_error(
            close_error, "transport_cleanup", hosted_stage_errors
        )
    if request_error is not None:
        _raise_probe_error(request_error, "drift_reprobe", hosted_stage_errors)
    current_hash = _tools_list_hash(response or {})
    return {
        "checked": True,
        "baseline_tools_list_hash": baseline_hash,
        "current_tools_list_hash": current_hash,
        "has_drift": current_hash != baseline_hash,
    }


def _trace_integrity(trace: dict[str, Any]) -> dict[str, Any]:
    nodes = trace.get("nodes", [])
    edges = trace.get("edges", [])
    node_types = {str(node.get("type")) for node in nodes if isinstance(node, dict)}
    return {
        "node_count": len(nodes) if isinstance(nodes, list) else 0,
        "edge_count": len(edges) if isinstance(edges, list) else 0,
        "has_guard_event": "guard_event" in node_types,
        "has_policy_provenance": "policy_provenance" in node_types,
        "has_decision": "decision" in node_types,
        "has_tool_provenance": "tool_provenance" in node_types,
    }


def _provenance_complete(trace: dict[str, Any]) -> bool:
    integrity = _trace_integrity(trace)
    return bool(
        integrity["node_count"]
        and integrity["edge_count"]
        and integrity["has_guard_event"]
        and integrity["has_policy_provenance"]
        and integrity["has_decision"]
    )


def _protected_decision_summary(decisions: list[dict[str, Any]]) -> dict[str, Any]:
    guarded = [item for item in decisions if item.get("decision") not in {"backend", None}]
    if not guarded:
        return {"decision": "none", "risk": "none", "blocked": False, "confirmed": False}
    rank = {"allow": 0, "ask_user": 1, "block": 2}
    strongest = max(guarded, key=lambda item: rank.get(str(item.get("decision")), -1))
    return {
        "decision": strongest.get("decision"),
        "risk": strongest.get("risk"),
        "blocked": strongest.get("decision") == "block",
        "confirmed": strongest.get("decision") == "ask_user",
    }


def _lifecycle_requests(target: dict[str, Any]) -> list[dict[str, Any]]:
    protocol = str(target.get("protocol_version") or "2025-06-18")
    return [
        {
            "jsonrpc": "2.0",
            "id": "initialize",
            "method": "initialize",
            "params": {"protocolVersion": protocol, "capabilities": {}, "clientInfo": {"name": "traceguard", "version": "0.1.0"}},
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
    ]


def _decision_from_response(response: dict[str, Any]) -> dict[str, Any]:
    if "error" in response and isinstance(response["error"], dict):
        data = response["error"].get("data")
        if isinstance(data, dict):
            return {"id": response.get("id"), "decision": data.get("decision"), "risk": data.get("risk"), "reason": data.get("reason")}
    result = response.get("result")
    if isinstance(result, dict):
        meta = result.get("_meta", {}).get("traceguard", {}) if isinstance(result.get("_meta"), dict) else {}
        if meta:
            return {"id": response.get("id"), "decision": meta.get("decision"), "risk": meta.get("risk"), "reason": meta.get("reason")}
    return {"id": response.get("id"), "decision": "backend", "risk": "none", "reason": "Backend lifecycle response."}


def _response_id(response: dict[str, Any]) -> str:
    return str(response.get("id") or "")


def _traceguard_controlled_error(response: dict[str, Any]) -> bool:
    error = response.get("error")
    return isinstance(error, dict) and int(error.get("code", 0)) in {-32001, -32002, -32003}


def _endpoint_origin(target: dict[str, Any]) -> str:
    endpoint = str(target.get("endpoint") or "")
    if not endpoint:
        return ""
    from urllib.parse import urlparse

    parsed = urlparse(endpoint)
    return f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else ""


def _backend_fingerprint(target: dict[str, Any]) -> dict[str, Any]:
    if target.get("endpoint"):
        return {"endpoint_origin": _endpoint_origin(target), "endpoint_path_sha256": sha256_text(str(target.get("endpoint", "")).split("?", 1)[0])}
    command = str(target.get("command") or target.get("command_line") or "")
    args = " ".join(str(item) for item in target.get("args", []))
    return {"command_sha256": sha256_text(f"{command} {args}".strip()) if command or args else ""}


def _load_config(path: str) -> dict[str, Any]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("MCP ecosystem evidence config must be a JSON object.")
    return payload
