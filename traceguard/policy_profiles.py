from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from traceguard.models import PolicyConfig
from traceguard.policy_loader import DEFAULT_POLICY
from traceguard.store import AuditStore

DEFAULT_POLICY_PROFILES: dict[str, Path] = {
    "default": Path("policies/default.yaml"),
    "balanced": Path("policies/balanced.json"),
    "strict": Path("policies/strict.json"),
}


def list_policy_profiles() -> list[dict[str, Any]]:
    profiles: list[dict[str, Any]] = []
    for name, path in DEFAULT_POLICY_PROFILES.items():
        try:
            config = load_policy_profile(name)
            profiles.append(
                {
                    "name": name,
                    "path": str(path),
                    "exists": path.exists(),
                    "summary": {
                        "sensitive_path_count": len(config.sensitive_paths),
                        "secret_key_count": len(config.secret_keys),
                        "dangerous_exec_pattern_count": len(config.dangerous_exec_patterns),
                    },
                }
            )
        except Exception as exc:
            profiles.append({"name": name, "path": str(path), "exists": path.exists(), "error": str(exc)})
    return profiles


def load_policy_profile(name_or_path: str | Path) -> PolicyConfig:
    path = _resolve_policy_path(name_or_path)
    raw = Path(path).read_text(encoding="utf-8")
    data = json.loads(raw)
    return PolicyConfig(
        sensitive_paths=tuple(data.get("sensitive_paths", DEFAULT_POLICY.sensitive_paths)),
        secret_keys=tuple(data.get("secret_keys", DEFAULT_POLICY.secret_keys)),
        dangerous_exec_patterns=tuple(data.get("dangerous_exec_patterns", DEFAULT_POLICY.dangerous_exec_patterns)),
    )


def export_policy_profile(name_or_path: str | Path, *, out: str | Path) -> dict[str, Any]:
    path = _resolve_policy_path(name_or_path)
    raw = Path(path).read_text(encoding="utf-8")
    data = json.loads(raw)
    out_path = Path(out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"source": str(path), "out": str(out_path), "config": data}


def save_policy_profile(name_or_path: str | Path, content: dict[str, Any], *, out: str | Path | None = None) -> dict[str, Any]:
    target = Path(out) if out else _resolve_policy_path(name_or_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(content, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"path": str(target), "config": content}


def save_policy_profile_versioned(
    store: AuditStore,
    name_or_path: str | Path,
    content: dict[str, Any],
    *,
    out: str | Path | None = None,
    note: str = "",
    created_by: str = "console",
) -> dict[str, Any]:
    result = save_policy_profile(name_or_path, content, out=out)
    version_id = store.create_policy_version(
        path=result["path"],
        config=result["config"],
        note=note,
        created_by=created_by,
    )
    result["version_id"] = version_id
    result["version"] = store.get_current_policy_version(result["path"])
    return result


def list_policy_version_history(store: AuditStore, path: str, limit: int = 50) -> list[dict[str, Any]]:
    return store.list_policy_versions(path, limit=limit)


def rollback_policy_profile(store: AuditStore, path: str, version_id: str, *, created_by: str = "console") -> dict[str, Any]:
    return store.rollback_policy_version(path, version_id, created_by=created_by)


def diff_policy_configs(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    keys = ["sensitive_paths", "secret_keys", "dangerous_exec_patterns"]
    diff: dict[str, Any] = {}
    for key in keys:
        left_values = list(left.get(key, []))
        right_values = list(right.get(key, []))
        diff[key] = {
            "added": [value for value in right_values if value not in left_values],
            "removed": [value for value in left_values if value not in right_values],
            "left_count": len(left_values),
            "right_count": len(right_values),
        }
    return diff


def _resolve_policy_path(name_or_path: str | Path) -> Path:
    candidate = Path(str(name_or_path))
    if candidate.exists():
        return candidate
    mapped = DEFAULT_POLICY_PROFILES.get(str(name_or_path))
    if mapped is not None:
        return mapped
    return candidate
