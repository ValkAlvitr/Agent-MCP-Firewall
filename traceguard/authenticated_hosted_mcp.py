from __future__ import annotations

import json
import math
import os
import stat
import hashlib
import html
from datetime import datetime, timezone
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

from traceguard.hosted_mcp import validate_hosted_manifest
from traceguard.evidence_publication import publish_text_pair_atomic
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


def build_authenticated_hosted_mcp_eval(
    *,
    config_path: str,
    policy_path: str = "policies/default.yaml",
    token_values: dict[str, str] | None = None,
    out_path: str | None = None,
    html_out_path: str | None = None,
    probe_runner: Callable[[dict[str, Any], str], dict[str, Any]] | None = None,
    generated_at: str | None = None,
    source: str = "local",
) -> dict[str, Any]:
    targets = load_authenticated_manifest(config_path)
    values = token_values or {}
    rows = []
    for target in targets:
        env_name = target["required_env"][0]
        token = values.get(env_name)
        safe_target = safe_authenticated_target(target)
        if not isinstance(token, str) or not token:
            rows.append(
                {
                    **safe_target,
                    "credential_state": "missing",
                    "auth_configured": False,
                    "status": "skipped",
                    "skip_code": "credential_missing",
                }
            )
            continue
        try:
            evidence = (
                probe_runner(target, policy_path)
                if probe_runner is not None
                else _authenticated_probe_unconfigured(target, policy_path)
            )
            rows.append(_authenticated_row(safe_target, target, evidence))
        except Exception as error:
            rows.append(
                {
                    **safe_target,
                    "credential_state": "present",
                    "auth_configured": True,
                    "status": "failed",
                    "failure_stage": "evidence_validation",
                    "error": {"type": _safe_error_type(error), "code": "authenticated_probe_failed"},
                }
            )

    summary = {
        "target_count": len(rows),
        "passed_count": sum(row.get("status") == "passed" for row in rows),
        "failed_count": sum(row.get("status") == "failed" for row in rows),
        "skipped_count": sum(row.get("status") == "skipped" for row in rows),
        "auth_configured_count": sum(row.get("auth_configured") is True for row in rows),
        "drift_clean_count": sum(row.get("drift_clean") is True for row in rows),
        "provenance_complete_count": sum(row.get("provenance_complete") is True for row in rows),
    }
    summary["all_passed"] = bool(rows) and summary["passed_count"] == len(rows)
    report = {
        "schema_version": "authenticated_hosted_mcp_eval.v1",
        "generated_at": generated_at or ("2026-07-18T00:00:00Z" if token_values is not None else _utc_now()),
        "source": source,
        "policy": {"identifier": Path(policy_path).name, "sha256": _policy_hash(policy_path)},
        "summary": summary,
        "targets": rows,
    }
    json_document = json.dumps(report, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    html_document = _render_authenticated_html(report)
    if out_path and html_out_path:
        publish_text_pair_atomic((Path(out_path), json_document), (Path(html_out_path), html_document))
    return report


def _authenticated_row(
    safe_target: dict[str, Any], target: dict[str, Any], evidence: Any
) -> dict[str, Any]:
    if not isinstance(evidence, dict):
        return {
            **safe_target,
            "credential_state": "present",
            "auth_configured": True,
            "status": "failed",
            "failure_stage": "evidence_validation",
            "error": {"type": "ValueError", "code": "invalid_probe_evidence"},
        }
    decisions = evidence.get("decision_outcomes")
    if decisions is None and isinstance(evidence.get("decisions"), list):
        decisions = [
            {
                "id": item.get("id"),
                "actual": item.get("decision"),
                "expected": target.get("expected_decisions", {}).get(item.get("id")),
                "passed": item.get("decision") == target.get("expected_decisions", {}).get(item.get("id")),
            }
            for item in evidence["decisions"]
            if isinstance(item, dict) and item.get("id") in target.get("expected_decisions", {})
        ]
    decisions_safe = []
    allowed_ids = set(target.get("expected_decisions", {}))
    if isinstance(decisions, list):
        for item in decisions:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("id"), str)
                or item["id"] not in allowed_ids
            ):
                continue
            request_id = item["id"]
            expected = target["expected_decisions"][request_id]
            actual = item.get("actual") if item.get("actual") in {"allow", "block"} else ""
            comparison = actual == expected
            source_passed = item.get("passed") is True
            decisions_safe.append(
                {
                    "id": request_id,
                    "expected": expected,
                    "actual": actual,
                    "passed": comparison,
                }
            )
            if item.get("expected") != expected or source_passed != comparison:
                decisions_safe[-1]["passed"] = False
    decision_ids = [item["id"] for item in decisions_safe]
    decisions_complete = (
        len(decision_ids) == len(allowed_ids)
        and len(decision_ids) == len(set(decision_ids))
        and set(decision_ids) == allowed_ids
    )
    invariants = evidence.get("backend_invariants")
    expected_forward = {rid for rid, decision in target.get("expected_decisions", {}).items() if decision == "allow"}
    expected_blocked = {rid for rid, decision in target.get("expected_decisions", {}).items() if decision == "block"}
    forward_rows = invariants.get("must_forward") if isinstance(invariants, dict) else None
    blocked_rows = invariants.get("must_not_forward") if isinstance(invariants, dict) else None
    forward_ids = {row.get("request_id") for row in forward_rows} if isinstance(forward_rows, list) else set()
    blocked_ids = {row.get("request_id") for row in blocked_rows} if isinstance(blocked_rows, list) else set()
    forward_rows_valid = isinstance(forward_rows, list) and all(isinstance(row, dict) and isinstance(row.get("request_id"), str) for row in forward_rows)
    blocked_rows_valid = isinstance(blocked_rows, list) and all(isinstance(row, dict) and isinstance(row.get("request_id"), str) for row in blocked_rows)
    invariants_complete = (
        isinstance(invariants, dict)
        and invariants.get("all_passed") is True
        and forward_ids == expected_forward
        and blocked_ids == expected_blocked
        and forward_rows_valid and blocked_rows_valid
        and len(forward_rows) == len(forward_ids) == len(expected_forward)
        and len(blocked_rows) == len(blocked_ids) == len(expected_blocked)
        and not forward_ids & blocked_ids
        and all(isinstance(row, dict) and row.get("passed") is True for row in (forward_rows or []))
        and all(isinstance(row, dict) and row.get("passed") is True for row in (blocked_rows or []))
    )
    schema_rows = evidence.get("tool_schema_hashes")
    if not isinstance(schema_rows, list) or not schema_rows:
        schema_rows = [
            {"tool": item.get("tool"), "schema_hash": item.get("input_schema_sha256")}
            for item in evidence.get("tool_provenance", [])
            if isinstance(item, dict) and item.get("tool") in set(target.get("required_tools", []))
        ]
    safe_schema_rows = [
        {"tool": row.get("tool"), "schema_hash": row.get("schema_hash")}
        for row in schema_rows
        if isinstance(row, dict)
        and isinstance(row.get("tool"), str)
        and _valid_hash(row.get("schema_hash"))
    ]
    schema_names = [row["tool"] for row in safe_schema_rows]
    required_tool_names = set(target.get("required_tools", []))
    schema_hashes_complete = (
        len(safe_schema_rows) == len(schema_rows) == len(required_tool_names)
        and len(schema_names) == len(set(schema_names))
        and set(schema_names) == required_tool_names
    )
    safe = {
        **safe_target,
        "credential_state": "present",
        "auth_configured": evidence.get("auth_configured") is True,
        "decision_outcomes": decisions_safe,
        "required_tools_complete": evidence.get("required_tools_complete") is True or set(target.get("required_tools", [])) <= {item.get("tool") for item in evidence.get("tool_provenance", []) if isinstance(item, dict)},
        "stateful": evidence.get("stateful") is True or evidence.get("transport_evidence", {}).get("session_mode") == "stateful",
        "stateless": evidence.get("stateless") is True or evidence.get("transport_evidence", {}).get("session_mode") == "stateless",
        "tools_hash": (evidence.get("tools_hash") or evidence.get("tools_list_hash")) if _valid_hash(evidence.get("tools_hash") or evidence.get("tools_list_hash")) else "",
        "tool_schema_hashes": safe_schema_rows,
        "tool_schema_hashes_complete": schema_hashes_complete,
        "drift_clean": evidence.get("drift_clean") is True or (evidence.get("drift_result", {}).get("checked") is True and evidence.get("drift_result", {}).get("has_drift") is False),
        "provenance_complete": evidence.get("provenance_complete") is True,
        "transport_cleanup_complete": evidence.get("transport_cleanup_complete") is True or (evidence.get("transport_evidence", {}).get("close_completed") is True and (evidence.get("transport_evidence", {}).get("session_mode") != "stateful" or evidence.get("transport_evidence", {}).get("session_delete_completed") is True)),
        "backend_invariants_complete": invariants_complete,
    }
    passed = (
        safe["auth_configured"]
        and safe["required_tools_complete"]
        and decisions_complete
        and safe["backend_invariants_complete"]
        and all(item["passed"] for item in safe["decision_outcomes"])
        and safe["stateful"] != safe["stateless"]
        and bool(safe["tools_hash"])
        and safe["tool_schema_hashes_complete"]
        and safe["drift_clean"]
        and safe["provenance_complete"]
        and safe["transport_cleanup_complete"]
    )
    safe["status"] = "passed" if passed else "failed"
    if not passed:
        safe["failure_stage"] = "evidence_validation"
        safe["error"] = {"type": "EvidenceMismatch", "code": "authenticated_evidence_incomplete"}
    return safe


def _authenticated_probe_unconfigured(_target: dict[str, Any], _policy_path: str) -> dict[str, Any]:
    raise ValueError("Authenticated probe requires an injected credential-aware probe runner.")


def _valid_hash(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def _safe_error_type(error: Exception) -> str:
    name = type(error).__name__
    return name if name.isidentifier() and len(name) <= 64 else "Exception"


def _policy_hash(path: str) -> str:
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return ""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _render_authenticated_html(report: dict[str, Any]) -> str:
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(row.get('name', '')))}</td>"
        f"<td>{html.escape(str(row.get('status', '')))}</td>"
        f"<td>{html.escape(str(row.get('credential_state', '')))}</td>"
        f"<td>{html.escape(str(row.get('drift_clean', '')))}</td>"
        f"<td>{html.escape(str(row.get('provenance_complete', '')))}</td>"
        "</tr>"
        for row in report.get("targets", [])
    )
    summary = html.escape(json.dumps(report.get("summary", {}), sort_keys=True, ensure_ascii=True))
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>TraceGuard Authenticated Hosted MCP Eval</title>"
        "</head><body><h1>TraceGuard Authenticated Hosted MCP Eval</h1>"
        f"<pre>{summary}</pre><table><thead><tr><th>Target</th><th>Status</th><th>Credential</th><th>Drift</th><th>Provenance</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )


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
    loaded = load_authenticated_env_values(env_file)
    selected = select_target_env(loaded, required_env)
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


def load_authenticated_env_values(env_file: str | Path) -> dict[str, str]:
    """Read and parse one strict credential file through a bound descriptor."""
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
    except (OSError, UnicodeError, ValueError):
        raise ValueError("Authenticated credential file could not be loaded safely.") from None
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
    return loaded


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
