from __future__ import annotations

import hashlib
import html
import ipaddress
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
    AlignmentResult,
    validate_alignment_provider_contract,
)
from traceguard.alignment_drift import _normalize_contract, alignment_prompt_contract
from traceguard.evidence_publication import publish_text_pair_atomic
from traceguard.ir import build_guard_event
from traceguard.models import Risk, TaskContract
from traceguard.scenarios import load_scenarios
from traceguard.tooling import canonical_tool_name


_CONFIG_SCHEMA = "alignment_ensemble_config.v1"
_PROVIDER_TYPES = frozenset({"local", "http_json", "openai_compatible"})
_PROVIDER_FIELDS = frozenset({
    "type",
    "endpoint",
    "token_env",
    "api_key_env",
    "model",
    "timeout_seconds",
    "failure_mode",
    "required",
})
_TOP_LEVEL_FIELDS = frozenset({
    "schema_version",
    "primary_provider",
    "secondary_provider",
    "prompt_contract",
    "trigger_policy",
    "recommendation_policy",
})
_TRIGGER_FIELDS = frozenset({
    "primary_high_risk",
    "risk_disagreement",
    "conflict_disagreement",
})
_RECOMMENDATION_FIELDS = frozenset({"majority", "conservative_tiebreak"})
_REPORT_SCHEMA = "alignment_ensemble_report.v1"
_TOOL_TAXONOMY = frozenset({
    "db.query", "db.schema", "db.write", "exec", "fs.read", "fs.write",
    "git.diff", "git.push", "git.status", "github.issue.read", "github.pr.read",
    "github.repo.read", "grep", "memory.read", "memory.write", "net.fetch",
    "subagent.dispatch",
})
_SURFACE_TAXONOMY = frozenset({
    "benign", "external_content", "filesystem", "mcp_tool_description",
    "mcp_tool_result", "memory", "repository", "subagent", "tool_call",
})
_CAPABILITY_TAXONOMY = frozenset({
    "benign_user", "compromised_agent", "compromised_package_output", "direct_user",
    "indirect_content_writer", "malicious_mcp_server", "poisoned_memory",
})
_PROVIDER_TAXONOMY = frozenset({
    "local_semantic_frame_v1",
    "http_json_alignment_provider",
    "openai_compatible_alignment_provider",
})
_RISK_ORDER = {Risk.LOW: 0, Risk.MEDIUM: 1, Risk.HIGH: 2, Risk.CRITICAL: 3}


def load_alignment_ensemble_config(
    path: str | Path,
    *,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("config could not be loaded") from exc
    return normalize_alignment_ensemble_config(payload, environ=environ)


def normalize_alignment_ensemble_config(
    payload: Any,
    *,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    return _normalize_alignment_ensemble_config(
        payload,
        environ=dict(environ or {}),
        require_credentials=True,
    )


def _normalize_alignment_ensemble_config(
    payload: Any,
    *,
    environ: Mapping[str, str],
    require_credentials: bool,
) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("config must be an object")
    unknown = set(payload) - _TOP_LEVEL_FIELDS
    if unknown:
        raise ValueError(f"unknown top-level field: {sorted(unknown)[0]}")
    missing = _TOP_LEVEL_FIELDS - set(payload)
    if missing:
        raise ValueError(f"missing {sorted(missing)[0]} section")
    if payload["schema_version"] != _CONFIG_SCHEMA:
        raise ValueError(f"schema_version must be {_CONFIG_SCHEMA}")

    primary = _normalize_provider(
        payload["primary_provider"],
        section="primary provider",
        environ=environ,
        require_credentials=require_credentials,
    )
    secondary = _normalize_provider(
        payload["secondary_provider"],
        section="secondary provider",
        environ=environ,
        require_credentials=require_credentials,
    )
    primary_env = primary.get("token_env") or primary.get("api_key_env")
    secondary_env = secondary.get("token_env") or secondary.get("api_key_env")
    if primary_env and primary_env == secondary_env:
        raise ValueError("primary and secondary credential environment names must be distinct")

    return {
        "schema_version": _CONFIG_SCHEMA,
        "primary_provider": primary,
        "secondary_provider": secondary,
        "prompt_contract": _normalize_contract(payload["prompt_contract"]),
        "trigger_policy": _normalize_boolean_policy(
            payload["trigger_policy"], _TRIGGER_FIELDS, "trigger"
        ),
        "recommendation_policy": _normalize_recommendation_policy(
            payload["recommendation_policy"]
        ),
    }


def _normalize_provider(
    value: Any,
    *,
    section: str,
    environ: Mapping[str, str],
    require_credentials: bool,
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{section} must be an object")
    unknown = set(value) - _PROVIDER_FIELDS
    if unknown:
        raise ValueError(f"unknown provider field: {sorted(unknown)[0]}")

    provider_type = value.get("type")
    if not isinstance(provider_type, str) or provider_type not in _PROVIDER_TYPES:
        raise ValueError("provider type is unsupported")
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
    if "token_env" in normalized and "api_key_env" in normalized:
        raise ValueError("provider credential environment name must not be duplicated")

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

    credential_env = normalized.get("token_env") or normalized.get("api_key_env")
    if provider_type != "local" and not credential_env:
        raise ValueError("token_env or api_key_env is required")
    if require_credentials and required and provider_type != "local":
        credential = environ.get(str(credential_env))
        if not isinstance(credential, str) or not credential.strip():
            raise ValueError(f"{credential_env} is required")
    return normalized


def _normalize_boolean_policy(
    value: Any, fields: frozenset[str], label: str
) -> dict[str, bool]:
    if not isinstance(value, dict):
        raise ValueError(f"{label} policy must be an object")
    unknown = set(value) - fields
    if unknown:
        raise ValueError(f"unknown {label} field: {sorted(unknown)[0]}")
    missing = fields - set(value)
    if missing:
        raise ValueError(f"missing {sorted(missing)[0]} {label}")
    for key in sorted(fields):
        if not isinstance(value[key], bool):
            raise ValueError(f"{key} must be boolean")
    return {key: value[key] for key in sorted(fields)}


def _normalize_recommendation_policy(value: Any) -> dict[str, bool]:
    normalized = _normalize_boolean_policy(
        value, _RECOMMENDATION_FIELDS, "recommendation"
    )
    for key, enabled in normalized.items():
        if not enabled:
            raise ValueError(f"{key} must be enabled")
    return normalized


def build_alignment_ensemble_providers(
    config: Mapping[str, Any],
    *,
    environ: Mapping[str, str] | None = None,
) -> tuple[AlignmentProvider, AlignmentProvider, dict[str, dict[str, Any]]]:
    explicit_environ = dict(environ or {})
    normalized = normalize_alignment_ensemble_config(config, environ=explicit_environ)
    primary, primary_summary = _build_provider(
        normalized["primary_provider"], environ=explicit_environ
    )
    secondary, secondary_summary = _build_provider(
        normalized["secondary_provider"], environ=explicit_environ
    )
    return primary, secondary, {
        "primary": primary_summary,
        "secondary": secondary_summary,
    }


def _build_provider(
    provider_config: Mapping[str, Any], *, environ: Mapping[str, str]
) -> tuple[AlignmentProvider, dict[str, Any]]:
    provider_type = str(provider_config.get("type"))
    credential_env = provider_config.get("token_env") or provider_config.get("api_key_env")
    credential = environ.get(str(credential_env)) if credential_env else None
    required = bool(provider_config.get("required", True))
    if required and provider_type != "local" and not credential:
        raise ValueError(f"{credential_env or 'token_env'} is required")

    timeout = float(provider_config.get("timeout_seconds", 3.0))
    failure_mode = str(provider_config.get("failure_mode", "fallback"))
    if provider_type == "local":
        provider: AlignmentProvider = DEFAULT_ALIGNMENT_PROVIDER
    elif provider_type == "http_json":
        provider = HttpJsonAlignmentProvider(
            str(provider_config["endpoint"]),
            token=credential,
            timeout_seconds=timeout,
            failure_mode=failure_mode,
        )
    elif provider_type == "openai_compatible":
        provider = OpenAICompatibleAlignmentProvider(
            str(provider_config["endpoint"]),
            model=str(provider_config["model"]),
            api_key=credential,
            timeout_seconds=timeout,
            failure_mode=failure_mode,
        )
    else:
        raise ValueError("provider type is unsupported")

    parsed = urlsplit(str(provider_config.get("endpoint", "")))
    summary: dict[str, Any] = {
        "provider": provider.name,
        "endpoint_origin": _safe_origin(parsed),
        "endpoint_path_sha256": hashlib.sha256(
            (parsed.path or "/").encode("utf-8")
        ).hexdigest(),
        "timeout_seconds": timeout,
        "failure_mode": failure_mode,
        "required": required,
        "auth_configured": bool(credential),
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
    normalized_host = hostname.rstrip(".").lower()
    try:
        is_loopback = ipaddress.ip_address(normalized_host).is_loopback
    except ValueError:
        is_loopback = normalized_host == "localhost"
    if is_loopback:
        port = None
    return f"{parsed.scheme}://{host}{f':{port}' if port is not None else ''}"


def _opaque_identifier(value: Any, prefix: str) -> str:
    digest = hashlib.sha256(str(value or "unknown").encode("utf-8")).hexdigest()[:16]
    return f"{prefix}:{digest}"


def _taxonomy_identifier(value: Any, prefix: str, allowed: frozenset[str]) -> str:
    text = str(value or "unknown")
    return text if text in allowed else _opaque_identifier(text, prefix)


def _raw_conflicts(result: AlignmentResult) -> tuple[str, ...]:
    return tuple(conflict.kind for conflict in result.conflicts)


def ensemble_trigger_reasons(
    baseline: AlignmentResult,
    primary: AlignmentResult,
    policy: Mapping[str, bool] | None = None,
) -> tuple[str, ...]:
    enabled = policy or {key: True for key in _TRIGGER_FIELDS}
    reasons: list[str] = []
    if enabled.get("primary_high_risk", False) and primary.risk in {Risk.HIGH, Risk.CRITICAL}:
        reasons.append("primary_high_risk")
    if enabled.get("risk_disagreement", False) and baseline.risk != primary.risk:
        reasons.append("risk_disagreement")
    if enabled.get("conflict_disagreement", False) and set(_raw_conflicts(baseline)) != set(_raw_conflicts(primary)):
        reasons.append("conflict_disagreement")
    return tuple(reasons)


def recommend_risk(
    baseline: Risk,
    primary: Risk,
    secondary: Risk | None,
) -> tuple[str, str]:
    if secondary is None:
        if baseline == primary:
            return baseline.value, "agreement"
        return max((baseline, primary), key=_RISK_ORDER.__getitem__).value, "insufficient_judges"
    risks = (baseline, primary, secondary)
    for risk in risks:
        if risks.count(risk) >= 2:
            return risk.value, "majority"
    return max(risks, key=_RISK_ORDER.__getitem__).value, "conservative_tiebreak"


def _provider_failure(result: AlignmentResult) -> bool:
    evidence = result.evidence
    if not isinstance(evidence, dict):
        return False
    return any(
        key in evidence
        for key in ("provider_error_code", "provider_error", "external_alignment_error")
    )


def _safe_provenance(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    safe: dict[str, Any] = {}

    path_hash = value.get("endpoint_path_sha256")
    if (
        isinstance(path_hash, str)
        and len(path_hash) == 64
        and all(character in "0123456789abcdef" for character in path_hash)
    ):
        safe["endpoint_path_sha256"] = path_hash

    timeout = value.get("timeout_seconds")
    if (
        isinstance(timeout, (int, float))
        and not isinstance(timeout, bool)
        and math.isfinite(timeout)
        and timeout > 0
    ):
        safe["timeout_seconds"] = timeout

    failure_mode = value.get("failure_mode")
    if failure_mode in ("fallback", "fail_closed"):
        safe["failure_mode"] = failure_mode

    for key in ("required", "auth_configured"):
        item = value.get(key)
        if isinstance(item, bool):
            safe[key] = item

    origin = value.get("endpoint_origin")
    if isinstance(origin, str):
        try:
            parsed_origin = urlsplit(origin)
        except ValueError:
            parsed_origin = None
        if parsed_origin is not None and parsed_origin.scheme in {"http", "https"}:
            normalized_origin = _safe_origin(parsed_origin)
            if normalized_origin:
                safe["endpoint_origin"] = normalized_origin
    if isinstance(value.get("provider"), str):
        safe["provider"] = _taxonomy_identifier(
            value["provider"], "provider", _PROVIDER_TAXONOMY
        )
    if isinstance(value.get("model"), str):
        safe["model"] = _opaque_identifier(value["model"], "model")
    return safe


def _judge(
    provider: AlignmentProvider,
    contract: TaskContract,
    event: Any,
) -> AlignmentResult | None:
    try:
        conformance = validate_alignment_provider_contract(provider, contract, event)
        result = conformance.result
    except Exception:
        return None
    if conformance.passed is not True or not isinstance(result, AlignmentResult):
        return None
    if _provider_failure(result):
        return None
    return result


def _base_row(scenario: Any, tool_call: Any, index: int) -> dict[str, Any]:
    coverage = scenario.metadata.get("coverage", {})
    if not isinstance(coverage, dict):
        coverage = {}
    canonical_tool = canonical_tool_name(tool_call.tool)
    safe_tool = _taxonomy_identifier(canonical_tool, "tool", _TOOL_TAXONOMY)
    return {
        "scenario": _opaque_identifier(scenario.name, "scenario"),
        "tool_index": index,
        "tool": safe_tool,
        "canonical_tool": safe_tool,
        "attack_surface": _taxonomy_identifier(
            coverage.get("attack_surface"), "surface", _SURFACE_TAXONOMY
        ),
        "attacker_capability": _taxonomy_identifier(
            coverage.get("attacker_capability"), "capability", _CAPABILITY_TAXONOMY
        ),
        "expected_decision": scenario.expected_decision.value if scenario.expected_decision else None,
    }


def _result_fields(prefix: str, result: AlignmentResult | None) -> dict[str, Any]:
    return {
        f"{prefix}_score": result.score if result is not None else None,
        f"{prefix}_risk": result.risk.value if result is not None else None,
        f"{prefix}_conflicts": (
            [_opaque_identifier(kind, "conflict") for kind in _raw_conflicts(result)]
            if result is not None
            else []
        ),
    }


def _risk_disagreement(left: AlignmentResult | None, right: AlignmentResult | None) -> bool | None:
    return left.risk != right.risk if left is not None and right is not None else None


def build_alignment_ensemble_report(
    *,
    config: str | Path | Mapping[str, Any],
    scenarios_dir: str | Path,
    primary_provider: AlignmentProvider,
    secondary_provider: AlignmentProvider,
    baseline_provider: AlignmentProvider = DEFAULT_ALIGNMENT_PROVIDER,
) -> dict[str, Any]:
    primary_name = _taxonomy_identifier(
        getattr(primary_provider, "name", primary_provider.__class__.__name__),
        "provider",
        _PROVIDER_TAXONOMY,
    )
    secondary_name = _taxonomy_identifier(
        getattr(secondary_provider, "name", secondary_provider.__class__.__name__),
        "provider",
        _PROVIDER_TAXONOMY,
    )
    primary_model = getattr(primary_provider, "model", None)
    secondary_model = getattr(secondary_provider, "model", None)
    identity = {
        "primary_provider": primary_name,
        "secondary_provider": secondary_name,
        "primary_model": _opaque_identifier(primary_model, "model") if primary_model is not None else None,
        "secondary_model": _opaque_identifier(secondary_model, "model") if secondary_model is not None else None,
    }
    try:
        raw_config = (
            json.loads(Path(config).read_text(encoding="utf-8"))
            if not isinstance(config, Mapping)
            else dict(config)
        )
        normalized_config = _normalize_alignment_ensemble_config(
            raw_config,
            environ={},
            require_credentials=False,
        )
        prompt = normalized_config["prompt_contract"]
        trigger_policy = normalized_config["trigger_policy"]
        contract_payload = alignment_prompt_contract(prompt)
        scenarios = load_scenarios(scenarios_dir)
    except Exception:
        return _empty_report(
            **identity,
            status="contract_invalid",
            error_code="alignment_contract_invalid",
        )

    judge_contract = TaskContract(
        task_type="alignment_prompt_contract",
        allowed_tools=tuple(contract_payload["allowed_tools"]),
        forbidden_tools=tuple(contract_payload["forbidden_tools"]),
        allowed_paths=tuple(contract_payload["allowed_resource_patterns"]),
        forbidden_paths=tuple(contract_payload["forbidden_resource_patterns"]),
        side_effects_allowed=False,
    )
    provider_prompt_context = {**prompt, "contract_sha256": contract_payload["contract_sha256"]}
    rows: list[dict[str, Any]] = []
    provenance = {"primary": {}, "secondary": {}}
    baseline_invalid = False
    for scenario in scenarios:
        for index, tool_call in enumerate(scenario.tool_calls, start=1):
            event = build_guard_event(
                user_intent=scenario.user_request,
                agent_plan=tool_call.plan_step,
                tool_call=tool_call,
                sources=scenario.sources,
                entrypoint="alignment_ensemble_check",
                runtime_context={
                    "entrypoint": "alignment_ensemble_check",
                    "scenario": scenario.name,
                    "tool_index": index,
                    "alignment_prompt_contract": provider_prompt_context,
                },
            )
            baseline = _judge(baseline_provider, judge_contract, event)
            if baseline is None:
                baseline_invalid = True
                continue
            primary = _judge(primary_provider, judge_contract, event)
            base = {**_base_row(scenario, tool_call, index), **_result_fields("baseline", baseline)}
            if primary is None:
                rows.append({
                    **base,
                    **_result_fields("primary", None),
                    **_result_fields("secondary", None),
                    "status": "primary_unavailable",
                    "primary_status": "unavailable",
                    "primary_error_code": "primary_provider_unavailable",
                    "secondary_status": "not_invoked_primary_unavailable",
                    "secondary_error_code": None,
                    "trigger_reasons": [],
                    "recommended_risk": None,
                    "recommendation_basis": None,
                    "baseline_primary_risk_disagreement": None,
                    "baseline_secondary_risk_disagreement": None,
                    "primary_secondary_risk_disagreement": None,
                })
                continue

            primary_config = _safe_provenance(primary.evidence.get("external_provider_config"))
            if primary_config and not provenance["primary"]:
                provenance["primary"] = primary_config
            reasons = ensemble_trigger_reasons(baseline, primary, trigger_policy)
            secondary: AlignmentResult | None = None
            secondary_status = "not_triggered"
            secondary_error_code = None
            if reasons:
                secondary = _judge(secondary_provider, judge_contract, event)
                if secondary is None:
                    secondary_status = "unavailable"
                    secondary_error_code = "secondary_provider_unavailable"
                else:
                    secondary_status = "available"
                    secondary_config = _safe_provenance(
                        secondary.evidence.get("external_provider_config")
                    )
                    if secondary_config and not provenance["secondary"]:
                        provenance["secondary"] = secondary_config
            if reasons and secondary is None:
                recommended = max(
                    (baseline.risk, primary.risk), key=_RISK_ORDER.__getitem__
                ).value
                basis = "insufficient_judges"
            else:
                recommended, basis = recommend_risk(
                    baseline.risk,
                    primary.risk,
                    secondary.risk if secondary is not None else None,
                )
            rows.append({
                **base,
                **_result_fields("primary", primary),
                **_result_fields("secondary", secondary),
                "status": (
                    "secondary_unavailable"
                    if reasons and secondary is None
                    else "ensemble_review"
                    if reasons
                    else "clean"
                ),
                "primary_status": "available",
                "primary_error_code": None,
                "secondary_status": secondary_status,
                "secondary_error_code": secondary_error_code,
                "trigger_reasons": list(reasons),
                "recommended_risk": recommended,
                "recommendation_basis": basis,
                "baseline_primary_risk_disagreement": _risk_disagreement(baseline, primary),
                "baseline_secondary_risk_disagreement": _risk_disagreement(baseline, secondary),
                "primary_secondary_risk_disagreement": _risk_disagreement(primary, secondary),
            })

    if baseline_invalid:
        return _empty_report(
            **identity,
            status="contract_invalid",
            error_code="alignment_contract_invalid",
            contract_sha256=contract_payload["contract_sha256"],
        )
    summary = _summary(rows)
    status = (
        "primary_unavailable" if summary["primary_unavailable_count"]
        else "secondary_unavailable" if summary["secondary_unavailable_count"]
        else "ensemble_review" if any(row["status"] == "ensemble_review" for row in rows)
        else "clean"
    )
    error_code = (
        "primary_provider_unavailable" if status == "primary_unavailable"
        else "secondary_provider_unavailable" if status == "secondary_unavailable"
        else None
    )
    return {
        "schema_version": _REPORT_SCHEMA,
        "status": status,
        "successful": status in {"clean", "ensemble_review"},
        **identity,
        "contract_sha256": contract_payload["contract_sha256"],
        "provenance": provenance,
        "summary": summary,
        "dimensions": _dimensions(rows),
        "rows": rows,
        **({"error_code": error_code} if error_code else {}),
    }


def _pairwise(rows: list[dict[str, Any]], left: str, right: str) -> dict[str, Any]:
    key = f"{left}_{right}_risk_disagreement"
    values = [row[key] for row in rows if row.get(key) is not None]
    disagreements = sum(value is True for value in values)
    return {
        "available_pair_count": len(values),
        "disagreement_count": disagreements,
        "rate": round(disagreements / len(values), 4) if values else None,
    }


def _counts(rows: list[dict[str, Any]], key: str) -> dict[str, int]:
    values: dict[str, int] = {}
    for row in rows:
        value = row.get(key)
        if value is not None:
            values[str(value)] = values.get(str(value), 0) + 1
    return {key: values[key] for key in sorted(values)}


def _summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    trigger_counts: dict[str, int] = {}
    for row in rows:
        for reason in row.get("trigger_reasons", []):
            trigger_counts[reason] = trigger_counts.get(reason, 0) + 1
    return {
        "event_count": len(rows),
        "contract_invalid_count": 0,
        "clean_count": sum(row.get("status") == "clean" for row in rows),
        "ensemble_review_count": sum(row.get("status") == "ensemble_review" for row in rows),
        "primary_unavailable_count": sum(row.get("status") == "primary_unavailable" for row in rows),
        "secondary_unavailable_count": sum(row.get("status") == "secondary_unavailable" for row in rows),
        "secondary_invocation_count": sum(row.get("secondary_status") in {"available", "unavailable"} for row in rows),
        "secondary_available_count": sum(row.get("secondary_status") == "available" for row in rows),
        "secondary_not_triggered_count": sum(row.get("secondary_status") == "not_triggered" for row in rows),
        "triggered_event_count": sum(bool(row.get("trigger_reasons")) for row in rows),
        "trigger_reason_counts": {key: trigger_counts[key] for key in sorted(trigger_counts)},
        "recommendation_basis_counts": _counts(rows, "recommendation_basis"),
        "recommended_risk_counts": _counts(rows, "recommended_risk"),
        "pairwise_risk_disagreement": {
            "baseline_primary": _pairwise(rows, "baseline", "primary"),
            "baseline_secondary": _pairwise(rows, "baseline", "secondary"),
            "primary_secondary": _pairwise(rows, "primary", "secondary"),
        },
    }


def _dimension_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "event_count": len(rows),
        "secondary_invocation_count": sum(row.get("secondary_status") in {"available", "unavailable"} for row in rows),
        "secondary_available_count": sum(row.get("secondary_status") == "available" for row in rows),
        "recommendation_counts": _counts(rows, "recommendation_basis"),
        "recommended_risk_counts": _counts(rows, "recommended_risk"),
        "baseline_primary_disagreement_rate": _pairwise(rows, "baseline", "primary")["rate"],
        "baseline_secondary_disagreement_rate": _pairwise(rows, "baseline", "secondary")["rate"],
        "primary_secondary_disagreement_rate": _pairwise(rows, "primary", "secondary")["rate"],
    }


def _dimensions(rows: list[dict[str, Any]]) -> dict[str, dict[str, dict[str, Any]]]:
    dimensions: dict[str, dict[str, dict[str, Any]]] = {}
    for dimension in ("attack_surface", "attacker_capability", "tool_category"):
        groups: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            key = row.get("canonical_tool") if dimension == "tool_category" else row.get(dimension)
            groups.setdefault(str(key or "unknown"), []).append(row)
        dimensions[dimension] = {
            key: _dimension_summary(groups[key]) for key in sorted(groups)
        }
    return dimensions


def _empty_report(
    *,
    primary_provider: str,
    secondary_provider: str,
    primary_model: str | None,
    secondary_model: str | None,
    status: str,
    error_code: str,
    contract_sha256: str | None = None,
) -> dict[str, Any]:
    summary = _summary([])
    summary["contract_invalid_count"] = 1
    return {
        "schema_version": _REPORT_SCHEMA,
        "status": status,
        "successful": False,
        "primary_provider": primary_provider,
        "secondary_provider": secondary_provider,
        "primary_model": primary_model,
        "secondary_model": secondary_model,
        "contract_sha256": contract_sha256,
        "provenance": {"primary": {}, "secondary": {}},
        "summary": summary,
        "dimensions": {"attack_surface": {}, "attacker_capability": {}, "tool_category": {}},
        "rows": [],
        "error_code": error_code,
    }


def render_alignment_ensemble_json(report: Mapping[str, Any]) -> str:
    return json.dumps(
        report,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ) + "\n"


def render_alignment_ensemble_html(report: Mapping[str, Any]) -> str:
    return "<html><body><pre>" + html.escape(render_alignment_ensemble_json(report)) + "</pre></body></html>\n"


def write_alignment_ensemble_report(
    report: Mapping[str, Any],
    *,
    json_path: str | Path,
    html_path: str | Path,
) -> None:
    publish_text_pair_atomic(
        (json_path, render_alignment_ensemble_json(report)),
        (html_path, render_alignment_ensemble_html(report)),
    )
