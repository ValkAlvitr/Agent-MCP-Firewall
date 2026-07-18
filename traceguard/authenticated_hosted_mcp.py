from __future__ import annotations

import json
import math
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

from traceguard.hosted_mcp import validate_hosted_manifest
from traceguard.live_mcp_credentials import is_valid_env_name, parse_env_text, select_target_env


_SCHEMA_VERSION = "authenticated_hosted_mcp_targets.v1"
_AUTHENTICATED_TARGET_FIELDS = {
    "name",
    "vendor",
    "category",
    "required",
    "transport",
    "endpoint",
    "allowed_hostname",
    "protocol_version",
    "auth_profile",
    "required_env",
    "user_request",
    "required_tools",
    "smoke_calls",
    "expected_decisions",
    "backend_invariants",
}
_HOSTED_TARGET_FIELDS = _AUTHENTICATED_TARGET_FIELDS - {"auth_profile", "required_env"}
_MAX_CREDENTIAL_FILE_BYTES = 1024 * 1024


@dataclass(frozen=True, repr=False)
class AuthenticatedCredentials:
    """In-memory bearer provider with report-safe public state."""

    credential_state: str
    auth_profile: str
    token_provider: Callable[[], str] = field(repr=False, compare=False)

    def report_fields(self) -> dict[str, str]:
        return {
            "auth_profile": self.auth_profile,
            "credential_state": self.credential_state,
        }

    def __repr__(self) -> str:
        return (
            "AuthenticatedCredentials("
            f"credential_state={self.credential_state!r}, "
            f"auth_profile={self.auth_profile!r})"
        )


def load_authenticated_manifest(path: str | Path) -> list[dict[str, Any]]:
    payload = json.loads(
        Path(path).read_text(encoding="utf-8"),
        object_pairs_hook=_json_object_without_duplicates,
        parse_constant=_reject_json_constant,
    )
    return validate_authenticated_manifest(payload)


def validate_authenticated_manifest(payload: dict[str, Any]) -> list[dict[str, Any]]:
    _require_json_value(payload)
    if not isinstance(payload, dict):
        raise ValueError("Authenticated hosted MCP manifest must be an object.")
    if set(payload) != {"schema_version", "targets"}:
        raise ValueError("Authenticated hosted MCP manifest contains unsupported fields.")
    if payload.get("schema_version") != _SCHEMA_VERSION:
        raise ValueError(
            f"Authenticated hosted MCP manifest schema_version must be {_SCHEMA_VERSION}."
        )
    targets = payload.get("targets")
    if not isinstance(targets, list) or not targets:
        raise ValueError("Authenticated hosted MCP manifest must contain a non-empty targets list.")

    core_targets: list[dict[str, Any]] = []
    auth_by_name: dict[str, tuple[str, list[str]]] = {}
    for index, target in enumerate(targets):
        if not isinstance(target, dict) or set(target) != _AUTHENTICATED_TARGET_FIELDS:
            raise ValueError(f"Authenticated hosted MCP target {index} has unsupported fields.")
        if target.get("auth_profile") != "bearer_env":
            raise ValueError("Authenticated hosted MCP targets require auth_profile bearer_env.")
        required_env = target.get("required_env")
        if (
            not isinstance(required_env, list)
            or len(required_env) != 1
            or not all(isinstance(name, str) and is_valid_env_name(name) for name in required_env)
        ):
            raise ValueError(
                "Authenticated hosted MCP required_env must contain one valid environment name."
            )
        core_targets.append({key: target[key] for key in _HOSTED_TARGET_FIELDS})
        name = target.get("name")
        if isinstance(name, str):
            auth_by_name[name] = ("bearer_env", list(required_env))

    normalized_core = validate_hosted_manifest(
        {"schema_version": "hosted_mcp_targets.v1", "targets": core_targets}
    )
    normalized: list[dict[str, Any]] = []
    for target in normalized_core:
        auth_profile, required_env = auth_by_name[target["name"]]
        enriched = dict(target)
        enriched["auth_profile"] = auth_profile
        enriched["required_env"] = required_env
        normalized.append(enriched)
    return normalized


def safe_authenticated_target(target: dict[str, Any]) -> dict[str, Any]:
    """Return only fields suitable for report-facing authenticated evidence."""
    return {
        "name": target["name"],
        "vendor": target["vendor"],
        "category": target["category"],
        "required": True,
        "transport": "streamable_http",
        "auth_profile": "bearer",
    }


def load_authenticated_credentials(
    env_file: str | Path, required_env: Sequence[str]
) -> AuthenticatedCredentials:
    if (
        not isinstance(required_env, Sequence)
        or isinstance(required_env, (str, bytes))
        or len(required_env) != 1
        or not all(isinstance(name, str) and is_valid_env_name(name) for name in required_env)
    ):
        raise ValueError("Authenticated credential environment name is invalid.")
    path = Path(env_file)
    descriptor: int | None = None
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        file_stat = os.fstat(descriptor)
        if not stat.S_ISREG(file_stat.st_mode) or stat.S_IMODE(file_stat.st_mode) != 0o600:
            raise ValueError("Authenticated credential file must be a regular file with mode 0600.")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, min(65536, _MAX_CREDENTIAL_FILE_BYTES - total + 1))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > _MAX_CREDENTIAL_FILE_BYTES:
                raise ValueError("Authenticated credential file is too large.")
        loaded = parse_env_text(b"".join(chunks).decode("utf-8"))
        selected = select_target_env(loaded, required_env)
    except (OSError, UnicodeError, ValueError):
        raise ValueError("Authenticated credential file could not be loaded safely.") from None
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
    token = selected.get(required_env[0])
    if not isinstance(token, str) or not token:
        raise ValueError("Authenticated credential is missing or empty.")

    def token_provider() -> str:
        return token

    return AuthenticatedCredentials(
        credential_state="present",
        auth_profile="bearer",
        token_provider=token_provider,
    )


def _json_object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Authenticated hosted MCP manifest contains duplicate JSON key.")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Authenticated hosted MCP manifest contains invalid JSON constant: {value}")


def _require_json_value(value: Any) -> None:
    if type(value) is dict:
        for key, nested in value.items():
            if type(key) is not str:
                raise ValueError("Authenticated hosted MCP JSON object keys must be strings.")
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
    raise ValueError("Authenticated hosted MCP manifest contains a non-JSON value.")
