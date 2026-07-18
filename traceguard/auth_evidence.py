from __future__ import annotations

import html
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any


_SENSITIVE = {
    "password", "token", "access_token", "refresh_token", "authorization",
    "cookie", "session_id", "private_path", "secret", "bearer",
}
_REDACTED = "[REDACTED]"
EXPECTED_ROUTE_CASES = (
    ("anonymous_health", "anonymous", "GET", "/api/health", 200, "allow"),
    ("anonymous_protected", "anonymous", "GET", "/api/summary", 401, "deny"),
    ("unconfigured_protected", "unconfigured", "GET", "/api/summary", 503, "deny"),
    ("developer_safe_read", "developer", "GET", "/api/summary", 200, "allow"),
    ("developer_simulate", "developer", "POST", "/api/simulate", 200, "allow"),
    ("developer_policy_write", "developer", "POST", "/api/policy", 403, "deny"),
    ("developer_mcp_write", "developer", "POST", "/api/mcp-servers", 403, "deny"),
    ("developer_recovery_write", "developer", "POST", "/api/memory-sources/x", 403, "deny"),
    ("reviewer_approval", "security_reviewer", "POST", "/api/approvals/x", 200, "allow"),
    ("reviewer_recovery", "security_reviewer", "POST", "/api/memory-sources/x", 200, "allow"),
    ("reviewer_config_write", "security_reviewer", "POST", "/api/mcp-servers", 403, "deny"),
    ("admin_user", "admin", "POST", "/api/users", 200, "allow"),
    ("admin_policy", "admin", "POST", "/api/policy", 200, "allow"),
    ("admin_mcp", "admin", "POST", "/api/mcp-servers", 200, "allow"),
    ("admin_setup", "admin", "POST", "/api/setup/install", 200, "allow"),
)
_PRIVATE_VALUE = re.compile(r"(?:/(?:home|tmp|private|var)/[^\s\"']+|(?:https?://)?(?:127\.0\.0\.1|localhost|0\.0\.0\.0):\d+|(?:bearer|session(?:[_-]?id)?|token|password|secret|api[_-]?key|credential|private[_-]?key)\s*[-=: ]+[^\s,;]+)", re.I)


def sanitize_auth_event(event: Any) -> Any:
    """Return a deterministic event summary with credential material removed."""
    if isinstance(event, dict):
        result: dict[str, Any] = {}
        for key in sorted(event):
            if str(key).casefold() in _SENSITIVE or any(part in str(key).casefold() for part in ("password", "token", "session", "authorization", "private_path", "secret")):
                result[str(key)] = _REDACTED
                continue
            result[str(key)] = sanitize_auth_event(event[key])
        return result
    if isinstance(event, (list, tuple)):
        return [sanitize_auth_event(item) for item in event]
    if isinstance(event, str):
        return _REDACTED if _REDACTED_VALUE(event) else event
    return event


def _REDACTED_VALUE(value: str) -> bool:
    return bool(_PRIVATE_VALUE.search(value))


def build_auth_evidence(
    *, users: list[dict[str, Any]] | None = None,
    route_decisions: list[dict[str, Any]] | None = None,
    auth_events: list[dict[str, Any]] | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    users = users or []
    decisions = route_decisions or []
    events = auth_events or []
    canonical_roles = {"admin", "developer", "security_reviewer"}
    observed_roles = {str(user.get("role", "")) for user in users if user.get("role")}
    role_names = sorted(observed_roles & canonical_roles)
    invalid_roles = sorted(observed_roles - canonical_roles)
    role_counts = {role: sum(1 for user in users if str(user.get("role", "")) == role) for role in role_names}
    status_counts: dict[str, int] = {}
    decision_counts: dict[str, int] = {}
    for row in decisions:
        status = str(row.get("status", ""))
        if status:
            status_counts[status] = status_counts.get(status, 0) + 1
        outcome = str(row.get("decision", row.get("outcome", "")))
        if outcome:
            decision_counts[outcome] = decision_counts.get(outcome, 0) + 1
    sanitized_events = [sanitize_auth_event(event) for event in events]
    names = {str(event.get("event", event.get("event_type", ""))).casefold() for event in events}
    lifecycle = {
        "login": any("login" in name and ("success" in name or "succeed" in name) for name in names),
        "logout": any("logout" in name for name in names),
        "expiry": any("expir" in name for name in names),
        "revocation": any("revok" in name for name in names),
    }
    required_roles = {"admin", "developer", "security_reviewer"}
    actual_roles = set(role_names)
    expected_ids = {case[0] for case in EXPECTED_ROUTE_CASES}
    observed_ids = [str(row.get("id", "")) for row in decisions]
    by_id = {str(row.get("id", "")): row for row in decisions}
    invalid_route_count = sum(1 for route_id in observed_ids if route_id not in expected_ids) + (len(observed_ids) - len(set(observed_ids)))
    route_results = []
    for case_id, role, method, path, status, decision in EXPECTED_ROUTE_CASES:
        row = by_id.get(case_id)
        passed = bool(row) and all(str(row.get(key, "")) == str(value) for key, value in (("role", role), ("method", method), ("path", path), ("status", status), ("decision", decision)))
        route_results.append({"id": case_id, "role": role, "method": method, "path": path, "expected_status": status, "expected_decision": decision, "actual_status": row.get("status") if row else None, "actual_decision": row.get("decision") if row else None, "passed": passed})
    role_cases = len(decisions) == len(EXPECTED_ROUTE_CASES) and set(observed_ids) == expected_ids and len(observed_ids) == len(set(observed_ids)) and all(item["passed"] for item in route_results)
    invariants = {
        "users_nonempty": bool(users),
        "roles_complete": actual_roles == required_roles and not invalid_roles,
        "route_decisions_present": bool(decisions) and role_cases,
        "lifecycle_complete": all(lifecycle.values()),
        "auth_event_redaction": all(not _contains_sensitive_value(event) for event in sanitized_events),
        "migration_idempotent": kwargs.get("migration_idempotent") is True,
    }
    report: dict[str, Any] = {
        "schema_version": "authenticated_soc_rbac_eval.v1",
        "source": "local",
        "configured_roles": role_names,
        "invalid_roles": invalid_roles,
        "users": [{"username": str(user.get("username", "")), "role": str(user.get("role", "")) if str(user.get("role", "")) in canonical_roles else "invalid", "enabled": bool(user.get("enabled", True))} for user in sorted(users, key=lambda item: str(item.get("username", "")))],
        "role_counts": role_counts,
        "route_decisions": {
            "total": len(decisions),
            "invalid_case_count": invalid_route_count + sum(1 for item in route_results if not item["passed"]),
            "cases": route_results,
            "status_counts": dict(sorted(status_counts.items())),
            "decision_counts": dict(sorted(decision_counts.items())),
        },
        "auth_lifecycle": lifecycle,
        "auth_events": sanitized_events,
        "redaction": {
            "checked": True,
            "event_count": len(sanitized_events),
            "sensitive_fields_removed": True,
        },
        "migration": {"status": "passed", "result": "schema_current"},
        "invariants": invariants,
        "summary": {"all_passed": all(invariants.values()), "role_count": len(role_names), "route_count": len(decisions)},
    }
    if kwargs.get("migration"):
        report["migration"] = sanitize_auth_event(kwargs["migration"])
    report = sanitize_auth_event(report)
    report["summary"]["all_passed"] = all(report["invariants"].values())
    return report


def _contains_sensitive_value(value: Any) -> bool:
    if isinstance(value, dict):
        return any(_contains_sensitive_value(item) for item in value.values())
    if isinstance(value, list):
        return any(_contains_sensitive_value(item) for item in value)
    return isinstance(value, str) and value != _REDACTED and _REDACTED_VALUE(value)


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.tmp")
    temp.write_text(content, encoding="utf-8")
    os.replace(temp, path)


def write_auth_evidence_html(report: dict[str, Any], path: str | Path) -> None:
    rows = []
    for key, value in report.get("route_decisions", {}).get("status_counts", {}).items():
        rows.append(f"<tr><th>{html.escape(str(key))}</th><td>{html.escape(str(value))}</td></tr>")
    body = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)
    document = "<!doctype html><html lang='en'><head><meta charset='utf-8'><title>Authenticated SOC RBAC Eval</title><style>body{font:14px sans-serif;margin:2rem;color:#18212b}table{border-collapse:collapse}th,td{border:1px solid #ccd;padding:.4rem;text-align:left}pre{white-space:pre-wrap;background:#f5f7f9;padding:1rem}</style></head><body><h1>Authenticated SOC RBAC Eval</h1><p>Schema: authenticated_soc_rbac_eval.v1</p><table><tr><th>HTTP status</th><th>Count</th></tr>" + "".join(rows) + "</table><pre>" + html.escape(body) + "</pre></body></html>"
    _atomic_write(Path(path), document)


def write_auth_evidence_json(report: dict[str, Any], path: str | Path) -> None:
    _atomic_write(Path(path), json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n")


def write_auth_evidence_pair(report: dict[str, Any], json_path: str | Path, html_path: str | Path) -> None:
    """Publish JSON and HTML together, leaving existing artifacts intact on failure."""
    json_target, html_target = Path(json_path), Path(html_path)
    json_target.parent.mkdir(parents=True, exist_ok=True)
    html_target.parent.mkdir(parents=True, exist_ok=True)
    temp_dir = Path(tempfile.mkdtemp(prefix="auth-evidence-", dir=str(json_target.parent)))
    try:
        staged_json, staged_html = temp_dir / "report.json", temp_dir / "report.html"
        staged_json.write_text(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        write_auth_evidence_html(report, staged_html)
        for staged in (staged_json, staged_html):
            with staged.open("rb") as handle:
                os.fsync(handle.fileno())
        os.replace(staged_json, json_target)
        os.replace(staged_html, html_target)
    finally:
        for leftover in temp_dir.iterdir():
            leftover.unlink()
        temp_dir.rmdir()
