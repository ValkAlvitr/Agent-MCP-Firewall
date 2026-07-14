from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from traceguard.models import PolicyConfig


def policy_provenance(
    *,
    policy_config: PolicyConfig,
    policy_path: str | Path | None = None,
    policy_source: str | None = None,
    version: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if policy_path is not None:
        path = Path(policy_path)
        raw = path.read_text(encoding="utf-8")
        payload = {
            "source": policy_source or "file",
            "path": str(path),
            "sha256": sha256_text(raw),
            "config_sha256": sha256_json(_policy_config_payload(policy_config)),
        }
    else:
        payload = {
            "source": policy_source or "inline",
            "path": None,
            "sha256": sha256_json(_policy_config_payload(policy_config)),
            "config_sha256": sha256_json(_policy_config_payload(policy_config)),
        }
    if version:
        payload["version_id"] = version.get("id")
        payload["version"] = version.get("version")
        payload["created_by"] = version.get("created_by")
        payload["created_at"] = version.get("created_at")
    return payload


def runtime_context_provenance(context: dict[str, Any] | None) -> dict[str, Any]:
    if not context:
        return {}
    cleaned = _jsonable(context)
    return {
        **cleaned,
        "context_sha256": sha256_json(cleaned),
    }


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_text(json.dumps(_jsonable(value), ensure_ascii=False, sort_keys=True, separators=(",", ":")))


def _policy_config_payload(config: PolicyConfig) -> dict[str, Any]:
    return {
        "sensitive_paths": list(config.sensitive_paths),
        "secret_keys": list(config.secret_keys),
        "dangerous_exec_patterns": list(config.dangerous_exec_patterns),
        "dsl_rules": list(config.dsl_rules),
    }


def _jsonable(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _jsonable(val) for key, val in sorted(value.items(), key=lambda item: str(item[0]))}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)
