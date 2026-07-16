from __future__ import annotations

import html
import json
import platform
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

from traceguard.live_mcp_credentials import is_valid_env_name
from traceguard.mcp_ecosystem import _probe_target


_EXACT_VERSION = re.compile(r"^[0-9]+(?:\.[0-9]+){1,3}(?:[-+][0-9A-Za-z.-]+)?$")
_OCI_DIGEST = re.compile(r"^sha256:[0-9a-fA-F]{64}$")
_GITHUB_MCP_IMAGE = "ghcr.io/github/github-mcp-server"
_GITHUB_MCP_VERSION = "v1.6.0"
_DOCKER_RUN_FLAGS = {
    "--detach",
    "--init",
    "--interactive",
    "--privileged",
    "--read-only",
    "--rm",
    "--tty",
    "-d",
    "-i",
    "-it",
    "-t",
    "-ti",
}

CommandRunner = Callable[[list[str]], str]
ProbeRunner = Callable[[dict[str, Any], str], dict[str, Any]]


def load_live_manifest(path: str | Path) -> list[dict[str, Any]]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Live MCP manifest must be a JSON object.")
    return validate_live_manifest(payload)


def validate_live_manifest(payload: dict[str, Any]) -> list[dict[str, Any]]:
    schema_version = payload.get("schema_version")
    if schema_version not in {"live_mcp_targets.v1", "live_mcp_targets.v2"}:
        raise ValueError(
            "Live MCP manifest schema_version must be live_mcp_targets.v1 or live_mcp_targets.v2."
        )
    targets = payload.get("targets")
    if not isinstance(targets, list) or not targets:
        raise ValueError("Live MCP manifest must contain a non-empty targets list.")

    rows: list[dict[str, Any]] = []
    names: set[str] = set()
    for index, item in enumerate(targets):
        if not isinstance(item, dict):
            raise ValueError(f"Live MCP target {index} must be an object.")
        row = dict(item)
        name = str(row.get("name") or "").strip()
        if not name:
            raise ValueError(f"Live MCP target {index} requires a name.")
        if name in names:
            raise ValueError(f"Live MCP target name is duplicate: {name}")
        names.add(name)

        ecosystem = str(row.get("package_ecosystem") or "")
        supported_ecosystems = (
            {"npm", "pypi", "oci"}
            if schema_version == "live_mcp_targets.v2"
            else {"npm", "pypi"}
        )
        if ecosystem not in supported_ecosystems:
            raise ValueError(f"Live MCP target {name} has unsupported package ecosystem: {ecosystem}")
        package_name = str(row.get("package_name") or "").strip()
        version = str(row.get("requested_version") or "").strip()
        if ecosystem != "oci" and (not package_name or not _EXACT_VERSION.fullmatch(version)):
            raise ValueError(f"Live MCP target {name} requires an exact version.")

        command = str(row.get("command") or "").strip()
        args = row.get("args")
        if not command or not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
            raise ValueError(f"Live MCP target {name} requires a command and string args.")
        if ecosystem == "oci":
            digest = str(row.get("image_digest") or "").strip()
            if package_name != _GITHUB_MCP_IMAGE or version != _GITHUB_MCP_VERSION:
                raise ValueError(
                    f"Live MCP OCI target {name} must use {_GITHUB_MCP_IMAGE} at {_GITHUB_MCP_VERSION}."
                )
            if not _OCI_DIGEST.fullmatch(digest):
                raise ValueError(f"Live MCP OCI target {name} requires a valid image_digest.")
            image_reference = f"{_GITHUB_MCP_IMAGE}@{digest}"
            if (
                command != "docker"
                or args.count(image_reference) != 1
                or _docker_run_image(args) != image_reference
            ):
                raise ValueError(
                    f"Live MCP target {name} must use docker run with digest-pinned image {image_reference}."
                )
            row["image_digest"] = digest
        else:
            launcher = " ".join([command, *args])
            version_pin = (
                f"{package_name}@{version}"
                if ecosystem == "npm"
                else f"{package_name}=={version}"
            )
            if version_pin not in launcher:
                raise ValueError(
                    f"Live MCP target {name} launcher must contain exact package version {version_pin}."
                )

        if schema_version == "live_mcp_targets.v2":
            required = row.get("required", True)
            required_env = row.get("required_env", [])
            if not isinstance(required, bool):
                raise ValueError(f"Live MCP target {name} required must be a boolean.")
            if not isinstance(required_env, list) or not all(
                isinstance(item, str) for item in required_env
            ):
                raise ValueError(f"Live MCP target {name} required_env must be a list of strings.")
            if len(required_env) != len(set(required_env)) or not all(
                is_valid_env_name(item) for item in required_env
            ):
                raise ValueError(
                    f"Live MCP target {name} required_env must contain unique valid environment names."
                )
            row["required"] = required
            row["required_env"] = list(required_env)

        row["transport"] = "stdio"
        row["package_ecosystem"] = ecosystem
        row["package_name"] = package_name
        row["requested_version"] = version
        rows.append(row)
    return rows


def _docker_run_image(args: list[str]) -> str | None:
    if not args or args[0] != "run":
        return None
    index = 1
    while index < len(args):
        argument = args[index]
        if argument == "--":
            return args[index + 1] if index + 1 < len(args) else None
        if not argument.startswith("-"):
            return argument
        if argument in _DOCKER_RUN_FLAGS or "=" in argument:
            index += 1
        else:
            index += 2
    return None


def build_live_mcp_eval(
    *,
    config_path: str,
    policy_path: str = "policies/default.yaml",
    out_path: str | None = None,
    html_out_path: str | None = None,
    command_runner: CommandRunner | None = None,
    probe_runner: ProbeRunner | None = None,
) -> dict[str, Any]:
    targets = load_live_manifest(config_path)
    run_command = command_runner or _run_command
    run_probe = probe_runner or _default_probe
    rows = [_evaluate_target(target, policy_path, run_command, run_probe) for target in targets]
    passed = sum(1 for row in rows if row["status"] == "passed")
    report = {
        "schema_version": "live_third_party_mcp_eval.v1",
        "source_config": str(config_path),
        "runtime_versions": _runtime_versions(run_command),
        "target_count": len(rows),
        "summary": {
            "passed_count": passed,
            "failed_count": len(rows) - passed,
            "all_passed": passed == len(rows),
            "transport_count": len({row.get("transport") for row in rows}),
            "category_count": len({row.get("category") for row in rows}),
            "package_ecosystem_count": len({row.get("package_ecosystem") for row in rows}),
            "provenance_complete_count": sum(bool(row.get("provenance_complete")) for row in rows),
            "drift_clean_count": sum(
                bool(row.get("drift_result", {}).get("checked"))
                and not bool(row.get("drift_result", {}).get("has_drift"))
                for row in rows
            ),
        },
        "targets": rows,
    }
    if out_path:
        path = Path(out_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    if html_out_path:
        write_live_mcp_eval_html(report, Path(html_out_path))
    return report


def write_live_mcp_eval_html(report: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    summary = report.get("summary", {})
    cards = "".join(
        f"<div class='card'><strong>{html.escape(str(label))}</strong><span>{html.escape(str(value))}</span></div>"
        for label, value in {
            "targets": report.get("target_count", 0),
            "passed": summary.get("passed_count", 0),
            "failed": summary.get("failed_count", 0),
            "categories": summary.get("category_count", 0),
            "provenance": f"{summary.get('provenance_complete_count', 0)}/{report.get('target_count', 0)}",
        }.items()
    )
    rows = []
    for target in report.get("targets", []):
        decision = target.get("protected_decision", {})
        error = target.get("error", {})
        detail = f"{error.get('stage', '')}: {error.get('message', '')}" if error else ""
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(target.get('name', '')))}</td>"
            f"<td>{html.escape(str(target.get('package_name', '')))}</td>"
            f"<td>{html.escape(str(target.get('requested_version', '')))}</td>"
            f"<td>{html.escape(str(target.get('resolved_version', '')))}</td>"
            f"<td>{html.escape(str(target.get('server_name', '')))} {html.escape(str(target.get('server_version', '')))}</td>"
            f"<td>{html.escape(str(target.get('status', '')))}</td>"
            f"<td>{html.escape(str(decision.get('decision', '')))}</td>"
            f"<td>{html.escape(str(target.get('provenance_complete', False)))}</td>"
            f"<td>{html.escape(detail)}</td>"
            "</tr>"
        )
    document = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>TraceGuard Live Third-Party MCP Eval</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 24px; color: #17202a; background: #f8fafc; }}
    .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 16px; }}
    .card {{ border: 1px solid #d7dde5; border-radius: 8px; padding: 12px; background: #fff; }}
    .card strong {{ display: block; color: #475569; font-size: 12px; text-transform: uppercase; }}
    .card span {{ display: block; color: #0f172a; font-size: 20px; font-weight: 700; margin-top: 6px; }}
    table {{ border-collapse: collapse; width: 100%; background: #fff; }}
    th, td {{ border: 1px solid #d7dde5; padding: 8px; vertical-align: top; text-align: left; }}
    th {{ background: #f1f5f9; }}
  </style>
</head>
<body>
  <h1>TraceGuard Live Third-Party MCP Eval</h1>
  <div class="cards">{cards}</div>
  <table>
    <thead><tr><th>Target</th><th>Package</th><th>Requested</th><th>Resolved</th><th>Server</th><th>Status</th><th>Decision</th><th>Provenance</th><th>Error</th></tr></thead>
    <tbody>{''.join(rows)}</tbody>
  </table>
</body>
</html>
"""
    path.write_text(document, encoding="utf-8")


def _evaluate_target(
    target: dict[str, Any],
    policy_path: str,
    command_runner: CommandRunner,
    probe_runner: ProbeRunner,
) -> dict[str, Any]:
    base = {
        "name": target["name"],
        "category": target.get("category", "unknown"),
        "transport": "stdio",
        "package_ecosystem": target["package_ecosystem"],
        "package_name": target["package_name"],
        "requested_version": target["requested_version"],
        "resolved_version": "",
    }
    try:
        base["resolved_version"] = _resolve_package_version(target, command_runner)
    except Exception as exc:
        return {**base, "status": "failed", "error": _safe_error("version_resolution", exc)}
    try:
        result = probe_runner(_expand_repo_root(target), policy_path)
        outcomes = _decision_outcomes(target.get("expected_decisions", {}), result.get("decisions", []))
        evidence = _safe_probe_evidence(result)
        passed = bool(result.get("ok")) and all(row["passed"] for row in outcomes)
        passed = passed and _evidence_complete(evidence)
        row = {**base, **evidence, "decision_outcomes": outcomes, "status": "passed" if passed else "failed"}
        if not passed:
            row["error"] = {
                "stage": "evidence_validation",
                "type": "EvidenceMismatch",
                "message": "Probe completed but expected decisions or provenance evidence did not match.",
            }
        return row
    except Exception as exc:
        return {**base, "status": "failed", "error": _safe_error("probe", exc)}


def _resolve_package_version(target: dict[str, Any], command_runner: CommandRunner) -> str:
    requested = target["requested_version"]
    if target["package_ecosystem"] == "npm":
        output = command_runner(
            ["npm", "view", f"{target['package_name']}@{requested}", "version", "--json"]
        )
        try:
            resolved = str(json.loads(output))
        except json.JSONDecodeError:
            resolved = output.strip().strip('"')
    else:
        output = command_runner([sys.executable, "-m", "pip", "index", "versions", target["package_name"]])
        match = re.search(r"\(([^)]+)\)", output)
        resolved = match.group(1) if match else ""
    if resolved != requested:
        raise ValueError(f"Resolved version {resolved or 'unknown'} does not match requested version {requested}.")
    return resolved


def _runtime_versions(command_runner: CommandRunner) -> dict[str, str]:
    commands = {
        "python": [sys.executable, "--version"],
        "node": ["node", "--version"],
        "npm": ["npm", "--version"],
        "npx": ["npx", "--version"],
        "uvx": ["uvx", "--version"],
    }
    versions = {"platform": platform.platform()}
    for name, command in commands.items():
        try:
            versions[name] = command_runner(command).strip()
        except Exception as exc:
            versions[name] = f"unavailable:{type(exc).__name__}"
    return versions


def _run_command(command: list[str]) -> str:
    completed = subprocess.run(
        command,
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return (completed.stdout or completed.stderr).strip()


def _default_probe(target: dict[str, Any], policy_path: str) -> dict[str, Any]:
    return _probe_target(target, policy_path=policy_path)


def _expand_repo_root(value: Any) -> Any:
    root = str(Path.cwd().resolve())
    if isinstance(value, str):
        return value.replace("{repo_root}", root)
    if isinstance(value, list):
        return [_expand_repo_root(item) for item in value]
    if isinstance(value, dict):
        return {key: _expand_repo_root(item) for key, item in value.items()}
    return value


def _decision_outcomes(expected: Any, decisions: Any) -> list[dict[str, Any]]:
    expected_rows = expected if isinstance(expected, dict) else {}
    actual = {
        str(row.get("id")): str(row.get("decision"))
        for row in decisions
        if isinstance(row, dict) and row.get("id") is not None
    }
    return [
        {
            "request_id": str(request_id),
            "expected": str(decision),
            "actual": actual.get(str(request_id), "missing"),
            "passed": actual.get(str(request_id)) == str(decision),
        }
        for request_id, decision in expected_rows.items()
    ]


def _safe_probe_evidence(result: dict[str, Any]) -> dict[str, Any]:
    return {
        "server_name": str(result.get("server_name") or ""),
        "server_version": str(result.get("server_version") or ""),
        "tool_count": int(result.get("tool_count") or len(result.get("tool_provenance", []))),
        "tools_list_hash": str(result.get("tools_list_hash") or ""),
        "tool_schema_hashes": [
            {
                "tool": str(row.get("tool") or ""),
                "schema_hash": str(row.get("input_schema_sha256") or row.get("input_schema_hash") or ""),
                "description_hash": str(row.get("description_sha256") or row.get("description_hash") or ""),
            }
            for row in result.get("tool_provenance", [])
            if isinstance(row, dict)
        ],
        "protected_decision": dict(result.get("protected_decision") or {}),
        "drift_result": dict(result.get("drift_result") or {}),
        "trace_integrity": dict(result.get("trace_integrity") or {}),
        "provenance_complete": bool(result.get("provenance_complete")),
    }


def _evidence_complete(evidence: dict[str, Any]) -> bool:
    hashes = evidence.get("tool_schema_hashes", [])
    drift = evidence.get("drift_result", {})
    return bool(
        evidence.get("server_name")
        and evidence.get("server_version")
        and len(str(evidence.get("tools_list_hash") or "")) == 64
        and hashes
        and all(
            len(str(row.get("schema_hash") or "")) == 64
            and len(str(row.get("description_hash") or "")) == 64
            for row in hashes
        )
        and drift.get("checked")
        and evidence.get("provenance_complete")
    )


def _safe_error(stage: str, exc: Exception) -> dict[str, str]:
    message = str(exc).replace(str(Path.home()), "~")
    message = re.sub(r"([?&](?:token|key|auth|password)=)[^&\s]+", r"\1[redacted]", message, flags=re.I)
    return {"stage": stage, "type": type(exc).__name__, "message": message[:500]}
