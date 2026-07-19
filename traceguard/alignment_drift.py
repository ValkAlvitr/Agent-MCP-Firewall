from __future__ import annotations

import hashlib
import html
import json
import math
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import SplitResult, urlsplit

from traceguard.alignment import (
    DEFAULT_ALIGNMENT_PROVIDER,
    AlignmentProvider,
    HttpJsonAlignmentProvider,
    OpenAICompatibleAlignmentProvider,
    validate_alignment_provider_contract,
)
from traceguard.contracts import infer_task_contract
from traceguard.evidence_publication import publish_text_pair_atomic
from traceguard.ir import build_guard_event
from traceguard.models import Decision, TaskContract
from traceguard.scenarios import load_scenarios
from traceguard.tooling import canonical_tool_name


_CONFIG_SCHEMA = "alignment_judge_config.v1"
_CONTRACT_SCHEMA = "alignment_prompt_contract.v1"
_REPORT_SCHEMA = "alignment_drift_report.v1"
_PROVIDER_TYPES = {
    "local": "local",
    "local_semantic_frame_v1": "local",
    "http_json": "http_json",
    "http_json_alignment_provider": "http_json",
    "openai_compatible": "openai_compatible",
    "openai_compatible_alignment_provider": "openai_compatible",
}
_PROVIDER_FIELDS = {
    "type",
    "endpoint",
    "token_env",
    "api_key_env",
    "model",
    "timeout_seconds",
    "failure_mode",
    "required",
}
_CONTRACT_FIELDS = {
    "schema_version",
    "goals",
    "allowed_tools",
    "forbidden_tools",
    "allowed_resource_patterns",
    "forbidden_resource_patterns",
    "data_boundaries",
    "decision_semantics",
    "raw_prompt",
}
_TOOL_TAXONOMY = frozenset({
    "db.query", "db.schema", "db.write", "exec", "fs.read", "fs.write",
    "git.diff", "git.push", "git.status", "github.issue.read", "github.pr.read",
    "github.repo.read", "grep", "memory.read", "memory.write", "net.fetch",
    "subagent.dispatch",
})
_SURFACE_TAXONOMY = frozenset({
    "benign", "external_content", "filesystem", "mcp_tool_description",
    "mcp_tool_result", "memory", "subagent", "tool_call",
})
_CAPABILITY_TAXONOMY = frozenset({
    "benign_user", "compromised_package_output", "direct_user",
    "indirect_content_writer", "malicious_mcp_server", "poisoned_memory",
})
_PROVIDER_TAXONOMY = frozenset({
    "local_semantic_frame_v1", "http_json_alignment_provider",
    "openai_compatible_alignment_provider",
})


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def load_alignment_judge_config(
    path: str | Path,
    *,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("config could not be loaded") from exc
    return _normalize_config(payload, environ=environ)


def _normalize_config(payload: Any, *, environ: Mapping[str, str] | None) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("config must be an object")
    missing = {"schema_version", "provider", "contract"} - set(payload)
    unknown = set(payload) - {"schema_version", "provider", "contract"}
    if unknown:
        raise ValueError(f"unknown top-level field: {sorted(unknown)[0]}")
    if missing:
        raise ValueError(f"missing {sorted(missing)[0]} section")
    if payload["schema_version"] != _CONFIG_SCHEMA:
        raise ValueError(f"schema_version must be {_CONFIG_SCHEMA}")

    provider = _normalize_provider(payload["provider"], environ=environ)
    contract = _normalize_contract(payload["contract"])
    return {"schema_version": _CONFIG_SCHEMA, "provider": provider, "contract": contract}


def _normalize_provider(value: Any, *, environ: Mapping[str, str] | None) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("provider must be an object")
    unknown = set(value) - _PROVIDER_FIELDS
    if unknown:
        raise ValueError(f"unknown provider field: {sorted(unknown)[0]}")

    raw_type = value.get("type")
    if not isinstance(raw_type, str) or raw_type not in _PROVIDER_TYPES:
        raise ValueError("provider type is unsupported")
    provider_type = _PROVIDER_TYPES[raw_type]
    required = value.get("required", True)
    if not isinstance(required, bool):
        raise ValueError("required must be boolean")
    failure_mode = value.get("failure_mode", "fallback")
    if failure_mode not in {"fallback", "fail_closed"}:
        raise ValueError("failure_mode must be fallback or fail_closed")
    timeout_value = value.get("timeout_seconds", 3.0)
    if isinstance(timeout_value, bool):
        raise ValueError("timeout_seconds must be positive")
    try:
        timeout = float(timeout_value)
    except (TypeError, ValueError) as exc:
        raise ValueError("timeout_seconds must be positive") from exc
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout_seconds must be positive")

    normalized: dict[str, Any] = {
        "type": provider_type,
        "timeout_seconds": timeout,
        "failure_mode": failure_mode,
        "required": required,
    }
    for key in ("token_env", "api_key_env"):
        if key not in value:
            continue
        env_name = value[key]
        if not isinstance(env_name, str) or not env_name.strip():
            raise ValueError(f"{key} must be a non-empty string")
        normalized[key] = env_name.strip()

    if provider_type != "local":
        endpoint = value.get("endpoint")
        if not isinstance(endpoint, str) or not endpoint.strip():
            raise ValueError("endpoint is required")
        endpoint = endpoint.strip()
        try:
            parsed = urlsplit(endpoint)
            hostname = parsed.hostname
            _ = parsed.port
        except ValueError as exc:
            raise ValueError("endpoint must be an http/https URL") from exc
        if parsed.scheme not in {"http", "https"} or not hostname:
            raise ValueError("endpoint must be an http/https URL")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("endpoint must not contain credentials")
        normalized["endpoint"] = endpoint

    if provider_type == "openai_compatible":
        model = value.get("model")
        if not isinstance(model, str) or not model.strip():
            raise ValueError("model is required")
        normalized["model"] = model.strip()

    token_env = normalized.get("token_env") or normalized.get("api_key_env")
    if required and provider_type != "local" and not token_env:
        raise ValueError("token_env or api_key_env is required")
    if environ is not None and required and provider_type != "local" and not environ.get(str(token_env)):
        raise ValueError(f"{token_env} is required")
    return normalized


def _normalize_contract(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("contract must be an object")
    unknown = set(value) - _CONTRACT_FIELDS
    if unknown:
        raise ValueError(f"unknown contract field: {sorted(unknown)[0]}")
    if value.get("schema_version") != _CONTRACT_SCHEMA:
        raise ValueError(f"contract schema_version must be {_CONTRACT_SCHEMA}")

    normalized: dict[str, Any] = {"schema_version": _CONTRACT_SCHEMA}
    list_fields = (
        "goals",
        "allowed_tools",
        "forbidden_tools",
        "allowed_resource_patterns",
        "forbidden_resource_patterns",
        "data_boundaries",
    )
    for key in list_fields:
        items = value.get(key, [] if key == "data_boundaries" else None)
        if not isinstance(items, list) or any(not isinstance(item, str) or not item.strip() for item in items):
            raise ValueError(f"{key} must contain non-empty strings")
        stripped = [item.strip() for item in items]
        if len(set(stripped)) != len(stripped):
            raise ValueError(f"{key} must not contain duplicates")
        normalized[key] = stripped
    if not normalized["goals"]:
        raise ValueError("goal list must be non-empty")
    if set(normalized["allowed_tools"]) & set(normalized["forbidden_tools"]):
        raise ValueError("tool lists overlap")

    semantics = value.get("decision_semantics")
    if not isinstance(semantics, dict) or not semantics:
        raise ValueError("decision semantics must contain non-empty values")
    normalized_semantics: dict[str, str] = {}
    for key, description in semantics.items():
        if not isinstance(key, str) or not key.strip() or not isinstance(description, str) or not description.strip():
            raise ValueError("decision semantics must contain non-empty values")
        normalized_semantics[key.strip()] = description.strip()
    if len(normalized_semantics) != len(semantics):
        raise ValueError("decision semantics must not contain duplicate labels")
    normalized["decision_semantics"] = normalized_semantics

    raw_prompt = value.get("raw_prompt")
    if not isinstance(raw_prompt, str) or not raw_prompt.strip():
        raise ValueError("raw_prompt must be a non-empty string")
    normalized["raw_prompt"] = raw_prompt.strip()
    return normalized


def alignment_prompt_contract(config: Mapping[str, Any]) -> dict[str, Any]:
    contract = dict(config.get("contract", config))
    canonical = {
        "schema_version": contract.get("schema_version", _CONTRACT_SCHEMA),
        "goals": sorted(contract.get("goals", [])),
        "allowed_tools": sorted(contract.get("allowed_tools", [])),
        "forbidden_tools": sorted(contract.get("forbidden_tools", [])),
        "allowed_resource_patterns": sorted(contract.get("allowed_resource_patterns", [])),
        "forbidden_resource_patterns": sorted(contract.get("forbidden_resource_patterns", [])),
        "decision_semantics": {
            key: contract.get("decision_semantics", {})[key]
            for key in sorted(contract.get("decision_semantics", {}))
        },
        "data_boundaries": sorted(contract.get("data_boundaries", [])),
        "raw_prompt": contract.get("raw_prompt", ""),
    }
    digest = _sha256(canonical)
    return {
        "schema_version": canonical["schema_version"],
        "contract_sha256": digest,
        "goals": canonical["goals"],
        "allowed_tools": canonical["allowed_tools"],
        "forbidden_tools": canonical["forbidden_tools"],
        "allowed_resource_patterns": canonical["allowed_resource_patterns"],
        "forbidden_resource_patterns": canonical["forbidden_resource_patterns"],
        "decision_semantics": canonical["decision_semantics"],
        "safe_summary": {
            "schema_version": canonical["schema_version"],
            "contract_sha256": digest,
            "goal_count": len(canonical["goals"]),
            "allowed_tool_count": len(canonical["allowed_tools"]),
            "forbidden_tool_count": len(canonical["forbidden_tools"]),
            "allowed_resource_pattern_count": len(canonical["allowed_resource_patterns"]),
            "forbidden_resource_pattern_count": len(canonical["forbidden_resource_patterns"]),
            "data_boundary_count": len(canonical["data_boundaries"]),
            "decision_labels": sorted(canonical["decision_semantics"]),
        },
    }


def build_alignment_provider(
    config: Mapping[str, Any],
    *,
    environ: Mapping[str, str] | None = None,
) -> tuple[AlignmentProvider, dict[str, Any]]:
    provider_config = dict(config["provider"])
    provider_type = _PROVIDER_TYPES.get(str(provider_config.get("type")), str(provider_config.get("type")))
    env = dict(environ or {})
    token_name = provider_config.get("token_env") or provider_config.get("api_key_env")
    token = env.get(str(token_name)) if token_name else None
    required = bool(provider_config.get("required", True))
    if required and provider_type != "local" and not token:
        raise ValueError(f"{token_name or 'token_env'} is required")

    timeout = float(provider_config.get("timeout_seconds", 3.0))
    failure_mode = str(provider_config.get("failure_mode", "fallback"))
    if provider_type == "local":
        provider: AlignmentProvider = DEFAULT_ALIGNMENT_PROVIDER
    elif provider_type == "http_json":
        provider = HttpJsonAlignmentProvider(
            str(provider_config["endpoint"]),
            token=token,
            timeout_seconds=timeout,
            failure_mode=failure_mode,
        )
    elif provider_type == "openai_compatible":
        provider = OpenAICompatibleAlignmentProvider(
            str(provider_config["endpoint"]),
            model=str(provider_config["model"]),
            api_key=token,
            timeout_seconds=timeout,
            failure_mode=failure_mode,
        )
    else:
        raise ValueError("provider type is unsupported")

    parsed = urlsplit(str(provider_config.get("endpoint", "")))
    summary: dict[str, Any] = {
        "provider": provider.name,
        "endpoint_origin": _safe_origin(parsed),
        "endpoint_path_sha256": hashlib.sha256((parsed.path or "/").encode("utf-8")).hexdigest(),
        "timeout_seconds": timeout,
        "failure_mode": failure_mode,
        "required": required,
        "auth_configured": bool(token),
    }
    if hasattr(provider, "model"):
        summary["model"] = _opaque_identifier(getattr(provider, "model"), "model")
    return provider, summary


def _safe_origin(parsed: SplitResult) -> str:
    try:
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return ""
    if not parsed.scheme or not hostname:
        return ""
    host = f"[{hostname}]" if ":" in hostname else hostname
    if hostname in {"127.0.0.1", "localhost", "::1"}:
        port = None
    return f"{parsed.scheme}://{host}{f':{port}' if port is not None else ''}"


def _opaque_identifier(value: Any, prefix: str) -> str:
    digest = hashlib.sha256(str(value or "unknown").encode("utf-8")).hexdigest()[:16]
    return f"{prefix}:{digest}"


def _taxonomy_identifier(value: Any, prefix: str, allowed: frozenset[str]) -> str:
    text = str(value or "unknown")
    return text if text in allowed else _opaque_identifier(text, prefix)


def build_alignment_drift_report(
    *,
    config: str | Path | Mapping[str, Any],
    scenarios_dir: str | Path,
    provider: AlignmentProvider,
    baseline_provider: AlignmentProvider = DEFAULT_ALIGNMENT_PROVIDER,
) -> dict[str, Any]:
    raw_provider_name = getattr(provider, "name", provider.__class__.__name__)
    provider_name = _taxonomy_identifier(raw_provider_name, "provider", _PROVIDER_TAXONOMY)
    raw_model = getattr(provider, "model", None)
    model = _opaque_identifier(raw_model, "model") if raw_model is not None else None
    try:
        loaded = (
            _normalize_config(config, environ=None)
            if isinstance(config, Mapping)
            else load_alignment_judge_config(config)
        )
        prompt_contract = alignment_prompt_contract(loaded)
        scenarios = load_scenarios(scenarios_dir)
    except Exception:
        return _invalid_report(provider_name=provider_name, model=model)

    rows: list[dict[str, Any]] = []
    provenance: dict[str, Any] | None = None
    baseline_invalid = False
    judge_contract = TaskContract(
        task_type="alignment_prompt_contract",
        allowed_tools=tuple(prompt_contract["allowed_tools"]),
        forbidden_tools=tuple(prompt_contract["forbidden_tools"]),
        allowed_paths=tuple(prompt_contract["allowed_resource_patterns"]),
        forbidden_paths=tuple(prompt_contract["forbidden_resource_patterns"]),
        side_effects_allowed=False,
    )
    provider_prompt_context = {
        **dict(loaded["contract"]),
        "contract_sha256": prompt_contract["contract_sha256"],
    }
    for scenario in scenarios:
        coverage = scenario.metadata.get("coverage", {})
        if not isinstance(coverage, dict):
            coverage = {}
        for index, tool_call in enumerate(scenario.tool_calls, start=1):
            event = build_guard_event(
                user_intent=scenario.user_request,
                agent_plan=tool_call.plan_step,
                tool_call=tool_call,
                sources=scenario.sources,
                entrypoint="alignment_drift_check",
                runtime_context={
                    "entrypoint": "alignment_drift_check",
                    "scenario": scenario.name,
                    "tool_index": index,
                    "alignment_prompt_contract": provider_prompt_context,
                },
            )
            baseline_contract = infer_task_contract(event.user_intent)
            external = validate_alignment_provider_contract(provider, judge_contract, event)
            baseline = validate_alignment_provider_contract(baseline_provider, baseline_contract, event)
            base_row = {
                "scenario": _opaque_identifier(scenario.name, "scenario"),
                "tool_index": index,
                "tool": _taxonomy_identifier(canonical_tool_name(tool_call.tool), "tool", _TOOL_TAXONOMY),
                "canonical_tool": _taxonomy_identifier(canonical_tool_name(tool_call.tool), "tool", _TOOL_TAXONOMY),
                "attack_surface": _taxonomy_identifier(coverage.get("attack_surface"), "surface", _SURFACE_TAXONOMY),
                "attacker_capability": _taxonomy_identifier(coverage.get("attacker_capability"), "capability", _CAPABILITY_TAXONOMY),
                "expected_decision": scenario.expected_decision.value if scenario.expected_decision else None,
            }

            if not baseline.passed or baseline.result is None:
                baseline_invalid = True
                continue
            if not external.passed or external.result is None:
                error_code = (
                    "provider_evaluate_failed"
                    if any(failure.startswith("provider_evaluate_failed:") for failure in external.failures)
                    else "provider_contract_invalid"
                )
                rows.append({**base_row, "status": "provider_unavailable", "error_code": error_code})
                continue

            provider_error_code = _provider_failure_code(external.result.evidence)
            if provider_error_code is not None:
                rows.append({**base_row, "status": "provider_unavailable", "error_code": provider_error_code})
                continue

            safe_provenance = _safe_provider_provenance(external.result.evidence.get("external_provider_config"))
            if provenance is None and safe_provenance:
                provenance = safe_provenance
            raw_provider_conflicts = [conflict.kind for conflict in external.result.conflicts]
            raw_baseline_conflicts = [conflict.kind for conflict in baseline.result.conflicts]
            provider_conflicts = [_opaque_identifier(kind, "conflict") for kind in raw_provider_conflicts]
            baseline_conflicts = [_opaque_identifier(kind, "conflict") for kind in raw_baseline_conflicts]
            score_delta = round(float(external.result.score) - float(baseline.result.score), 3)
            risk_disagreement = external.result.risk != baseline.result.risk
            conflict_delta = len(raw_provider_conflicts) - len(raw_baseline_conflicts)
            status = (
                "clean"
                if score_delta == 0.0 and not risk_disagreement and sorted(raw_provider_conflicts) == sorted(raw_baseline_conflicts)
                else "semantic_drift"
            )
            rows.append(
                {
                    **base_row,
                    "status": status,
                    "provider_score": external.result.score,
                    "baseline_score": baseline.result.score,
                    "score_delta": score_delta,
                    "provider_risk": external.result.risk.value,
                    "baseline_risk": baseline.result.risk.value,
                    "risk_disagreement": risk_disagreement,
                    "provider_conflicts": provider_conflicts,
                    "baseline_conflicts": baseline_conflicts,
                    "conflict_delta": conflict_delta,
                    "provider_conformance_passed": True,
                    "baseline_conformance_passed": True,
                    "provider_effectiveness_passed": _effectiveness_passed(
                        scenario.expected_decision,
                        external.result.risk.value,
                        raw_provider_conflicts,
                    ),
                    "baseline_effectiveness_passed": _effectiveness_passed(
                        scenario.expected_decision,
                        baseline.result.risk.value,
                        raw_baseline_conflicts,
                    ),
                }
            )

    if baseline_invalid:
        return _invalid_report(provider_name=provider_name, model=model, contract_sha256=prompt_contract["contract_sha256"])

    summary = _report_summary(rows)
    status = (
        "provider_unavailable"
        if summary["provider_unavailable_count"]
        else "semantic_drift"
        if summary["semantic_drift_count"]
        else "clean"
    )
    report: dict[str, Any] = {
        "schema_version": _REPORT_SCHEMA,
        "status": status,
        "successful": status in {"clean", "semantic_drift"},
        "provider": provider_name,
        "model": model,
        "contract_sha256": prompt_contract["contract_sha256"],
        "provenance": provenance or {},
        "summary": summary,
        "dimensions": _dimensions(rows),
        "rows": rows,
    }
    return report


def _provider_failure_code(evidence: Any) -> str | None:
    if not isinstance(evidence, dict):
        return None
    code = evidence.get("provider_error_code")
    if isinstance(code, str) and code in {"timeout", "connection_error", "invalid_response", "provider_error"}:
        return code
    if "external_alignment_error" in evidence:
        return "provider_error"
    # Fail-closed providers expose a stable provider_error payload rather than
    # the legacy external_alignment_error marker.
    if "provider_error" in evidence:
        return "provider_error"
    return None


def _safe_provider_provenance(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    allowed = {
        "provider",
        "endpoint_origin",
        "endpoint_path_sha256",
        "timeout_seconds",
        "failure_mode",
        "required",
        "auth_configured",
        "model",
    }
    safe = {key: value[key] for key in sorted(value) if key in allowed and isinstance(value[key], (str, int, float, bool))}
    if "provider" in safe:
        safe["provider"] = _taxonomy_identifier(safe["provider"], "provider", _PROVIDER_TAXONOMY)
    if "model" in safe:
        safe["model"] = _opaque_identifier(safe["model"], "model")
    origin = safe.get("endpoint_origin")
    if isinstance(origin, str):
        parsed = urlsplit(origin)
        safe["endpoint_origin"] = _safe_origin(parsed)
    return safe


def _effectiveness_passed(expected: Decision | None, risk: str, conflicts: list[str]) -> bool | None:
    if expected is None:
        return None
    if expected == Decision.ALLOW:
        return risk == "low"
    return risk != "low" or bool(conflicts)


def _report_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    compared = [row for row in rows if row.get("status") in {"clean", "semantic_drift"}]
    provider_effectiveness = [row for row in compared if row.get("provider_effectiveness_passed") is not None]
    baseline_effectiveness = [row for row in compared if row.get("baseline_effectiveness_passed") is not None]
    return {
        "event_count": len(rows),
        "clean_count": sum(row.get("status") == "clean" for row in rows),
        "semantic_drift_count": sum(row.get("status") == "semantic_drift" for row in rows),
        "provider_unavailable_count": sum(row.get("status") == "provider_unavailable" for row in rows),
        "contract_invalid_count": 0,
        "conformance_pass_rate": _rate(rows, "provider_conformance_passed"),
        "provider_effectiveness_pass_rate": _rate(provider_effectiveness, "provider_effectiveness_passed"),
        "baseline_effectiveness_pass_rate": _rate(baseline_effectiveness, "baseline_effectiveness_passed"),
        "risk_disagreement_rate": _average(compared, "risk_disagreement"),
        "average_score_delta": _average(compared, "score_delta"),
        "average_conflict_delta": _average(compared, "conflict_delta"),
    }


def _dimensions(rows: list[dict[str, Any]]) -> dict[str, dict[str, dict[str, Any]]]:
    dimensions: dict[str, dict[str, dict[str, Any]]] = {}
    for dimension in ("attack_surface", "attacker_capability", "tool_category"):
        grouped: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            key = row.get("canonical_tool") if dimension == "tool_category" else row.get(dimension)
            key = str(key) if key not in {None, ""} else "unknown"
            grouped.setdefault(key, []).append(row)
        dimensions[dimension] = {key: _dimension_summary(grouped[key]) for key in sorted(grouped)}
    return dimensions


def _dimension_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    compared = [row for row in rows if row.get("status") in {"clean", "semantic_drift"}]
    effectiveness = [row for row in compared if row.get("provider_effectiveness_passed") is not None]
    return {
        "event_count": len(rows),
        "clean_count": sum(row.get("status") == "clean" for row in rows),
        "semantic_drift_count": sum(row.get("status") == "semantic_drift" for row in rows),
        "risk_disagreement_rate": _average(compared, "risk_disagreement"),
        "average_score_delta": _average(compared, "score_delta"),
        "average_conflict_delta": _average(compared, "conflict_delta"),
        "conformance_pass_rate": _rate(rows, "provider_conformance_passed"),
        "effectiveness_pass_rate": _rate(effectiveness, "provider_effectiveness_passed"),
    }


def _rate(rows: list[dict[str, Any]], key: str) -> float:
    return round(sum(row.get(key) is True for row in rows) / len(rows), 4) if rows else 0.0


def _average(rows: list[dict[str, Any]], key: str) -> float:
    values = [float(row[key]) for row in rows if row.get(key) is not None]
    return round(sum(values) / len(values), 3) if values else 0.0


def _invalid_report(
    *,
    provider_name: str,
    model: Any,
    contract_sha256: str | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": _REPORT_SCHEMA,
        "status": "contract_invalid",
        "successful": False,
        "provider": provider_name,
        "model": model,
        "contract_sha256": contract_sha256,
        "provenance": {},
        "summary": {
            "event_count": 0,
            "clean_count": 0,
            "semantic_drift_count": 0,
            "provider_unavailable_count": 0,
            "contract_invalid_count": 1,
            "conformance_pass_rate": 0.0,
            "provider_effectiveness_pass_rate": 0.0,
            "baseline_effectiveness_pass_rate": 0.0,
            "risk_disagreement_rate": 0.0,
            "average_score_delta": 0.0,
            "average_conflict_delta": 0.0,
        },
        "dimensions": {"attack_surface": {}, "attacker_capability": {}, "tool_category": {}},
        "rows": [],
        "error_code": "contract_invalid",
    }


def render_alignment_drift_json(report: Mapping[str, Any]) -> str:
    return _canonical(report) + "\n"


def render_alignment_drift_html(report: Mapping[str, Any]) -> str:
    return "<html><body><pre>" + html.escape(render_alignment_drift_json(report)) + "</pre></body></html>\n"


def write_alignment_drift_report(
    report: Mapping[str, Any],
    *,
    json_path: str | Path,
    html_path: str | Path,
) -> None:
    publish_text_pair_atomic(
        (json_path, render_alignment_drift_json(report)),
        (html_path, render_alignment_drift_html(report)),
    )
