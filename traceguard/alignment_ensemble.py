from __future__ import annotations

import hashlib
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
)
from traceguard.alignment_drift import _normalize_contract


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

    explicit_environ = dict(environ or {})
    primary = _normalize_provider(
        payload["primary_provider"], section="primary provider", environ=explicit_environ
    )
    secondary = _normalize_provider(
        payload["secondary_provider"], section="secondary provider", environ=explicit_environ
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
    if required and provider_type != "local":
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


def _task_3_not_implemented(*_args: Any, **_kwargs: Any) -> Any:
    raise NotImplementedError("alignment ensemble reporting is implemented in Task 3")


build_alignment_ensemble_report = _task_3_not_implemented
ensemble_trigger_reasons = _task_3_not_implemented
recommend_risk = _task_3_not_implemented
render_alignment_ensemble_html = _task_3_not_implemented
render_alignment_ensemble_json = _task_3_not_implemented
write_alignment_ensemble_report = _task_3_not_implemented
