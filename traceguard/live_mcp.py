from __future__ import annotations

import html
import json
import os
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from traceguard.live_mcp_credentials import (
    is_valid_env_name,
    load_env_file,
    redact_secrets,
    select_target_env,
)
from traceguard.live_mcp_fixtures import sqlite_fixture
from traceguard.mcp_ecosystem import _probe_target


_EXACT_VERSION = re.compile(r"^[0-9]+(?:\.[0-9]+){1,3}(?:[-+][0-9A-Za-z.-]+)?$")
_OCI_DIGEST = re.compile(r"^sha256:[0-9a-fA-F]{64}$")
_GITHUB_MCP_IMAGE = "ghcr.io/github/github-mcp-server"
_GITHUB_MCP_VERSION = "v1.6.0"
_LIVE_PROCESS_ENV_ALLOWLIST = ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "XDG_CACHE_HOME")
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
PrerequisiteChecker = Callable[[str], bool]
SleepRunner = Callable[[float], None]

_TRANSIENT_RETRY_DELAY_SECONDS = 0.25
_UNRESOLVED_PLACEHOLDER = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}")


class _UnresolvedPlaceholderError(ValueError):
    pass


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
            version_pin = (
                f"{package_name}@{version}"
                if ecosystem == "npm"
                else f"{package_name}=={version}"
            )
            valid_launcher = (
                command == "npx" and args[:2] == ["-y", version_pin]
                if ecosystem == "npm"
                else command == "uvx"
                and args[:3] == ["--from", version_pin, package_name]
            )
            if not valid_launcher:
                raise ValueError(
                    f"Live MCP target {name} launcher must execute exact package version {version_pin}."
                )

        if row.get("category") == "database" and args.count("{sqlite_db_path}") != 1:
            raise ValueError(
                f"Live MCP database target {name} args must contain exactly one {{sqlite_db_path}}."
            )
        if package_name == _GITHUB_MCP_IMAGE:
            if args.count("{container_name}") != 1:
                raise ValueError(
                    f"Live MCP GitHub target {name} args must contain exactly one {{container_name}}."
                )
            owner_label = "traceguard.live-mcp-owner={container_owner}"
            if args.count(owner_label) != 1:
                raise ValueError(
                    f"Live MCP GitHub target {name} args must contain exactly one container_owner label."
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

        backend_invariants = row.get("backend_invariants")
        configured_requests = _configured_probe_requests(row)
        request_id_keys: set[tuple[str, str]] = set()
        for request in configured_requests:
            request_id = request.get("id")
            if request_id is None:
                continue
            request_id_key = (
                type(request_id).__name__,
                json.dumps(request_id, sort_keys=True, ensure_ascii=True),
            )
            if request_id_key in request_id_keys:
                raise ValueError(f"Live MCP target {name} has duplicate request id: {request_id}")
            request_id_keys.add(request_id_key)
        if backend_invariants is not None:
            if not isinstance(backend_invariants, dict):
                raise ValueError(f"Live MCP target {name} backend_invariants must be an object.")
            if any(
                request.get("method") == "tools/call"
                and (
                    not isinstance(request.get("id"), str)
                    or not request["id"]
                )
                for request in configured_requests
            ):
                raise ValueError(
                    f"Live MCP target {name} backend_invariants tools/call ids must be non-empty strings."
                )
            normalized_invariants = {}
            for key in ("must_forward", "must_not_forward", "forbidden_tool_patterns"):
                values = backend_invariants.get(key, [])
                if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
                    raise ValueError(
                        f"Live MCP target {name} backend_invariants {key} must be a list of strings."
                    )
                normalized_invariants[key] = list(values)
            must_forward = normalized_invariants["must_forward"]
            must_not_forward = normalized_invariants["must_not_forward"]
            if len(must_forward) != len(set(must_forward)) or len(must_not_forward) != len(
                set(must_not_forward)
            ):
                raise ValueError(
                    f"Live MCP target {name} backend_invariants request ids must be unique."
                )
            if set(must_forward) & set(must_not_forward):
                raise ValueError(
                    f"Live MCP target {name} backend_invariants request ids must be disjoint."
                )
            tool_call_ids = {
                request["id"]
                for request in configured_requests
                if request.get("method") == "tools/call"
                and isinstance(request.get("id"), str)
            }
            if not set(must_forward + must_not_forward) <= tool_call_ids:
                raise ValueError(
                    f"Live MCP target {name} backend_invariants must reference configured tools/call request ids."
                )
            row["backend_invariants"] = normalized_invariants

        row["transport"] = "stdio"
        row["package_ecosystem"] = ecosystem
        row["package_name"] = package_name
        row["requested_version"] = version
        rows.append(row)
    return rows


def _configured_probe_requests(target: dict[str, Any]) -> list[dict[str, Any]]:
    requests = target.get("requests")
    if isinstance(requests, list) and requests:
        return [request for request in requests if isinstance(request, dict)]
    smoke_calls = target.get("smoke_calls", [])
    if not isinstance(smoke_calls, list):
        return []
    return [request for request in smoke_calls if isinstance(request, dict)]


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
    env_file: str | None = None,
    env_values: Mapping[str, str] | None = None,
    prerequisite_checker: PrerequisiteChecker | None = None,
    sleep_runner: SleepRunner | None = None,
    command_runner: CommandRunner | None = None,
    probe_runner: ProbeRunner | None = None,
) -> dict[str, Any]:
    targets = load_live_manifest(config_path)
    run_command = command_runner or _run_command
    run_probe = probe_runner or _default_probe
    check_prerequisite = prerequisite_checker or _default_prerequisite_checker
    sleep_for_retry = sleep_runner or time.sleep
    loaded_env = dict(env_values or {})
    env_error: Exception | None = None
    if env_file:
        try:
            loaded_env.update(load_env_file(env_file))
        except Exception as exc:
            env_error = exc
    rows = [
        _evaluate_target(
            target,
            policy_path,
            run_command,
            run_probe,
            check_prerequisite,
            loaded_env,
            env_error,
            sleep_for_retry,
        )
        for target in targets
    ]
    summary = _build_summary(rows)
    report = {
        "schema_version": "live_third_party_mcp_eval.v2",
        "source_config": str(config_path),
        "runtime_versions": _runtime_versions(run_command),
        "target_count": len(rows),
        "summary": {
            **summary,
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
    json_document = json.dumps(report, ensure_ascii=False, indent=2)
    if out_path and html_out_path:
        html_document = render_live_mcp_eval_html(report)
        _atomic_write_text_pair(
            (Path(out_path), json_document),
            (Path(html_out_path), html_document),
        )
    elif out_path:
        _atomic_write_text(Path(out_path), json_document)
    elif html_out_path:
        write_live_mcp_eval_html(report, Path(html_out_path))
    return report


def write_live_mcp_eval_html(report: dict[str, Any], path: Path) -> None:
    _atomic_write_text(path, render_live_mcp_eval_html(report))


def render_live_mcp_eval_html(report: dict[str, Any]) -> str:
    summary = report.get("summary", {})
    cards = "".join(
        f"<div class='card'><strong>{html.escape(str(label))}</strong><span>{html.escape(str(value))}</span></div>"
        for label, value in {
            "targets": report.get("target_count", 0),
            "passed": summary.get("passed_count", 0),
            "failed": summary.get("failed_count", 0),
            "skipped": summary.get("skipped_count", 0),
            "required failure": summary.get("required_failed_count", 0),
            "categories": summary.get("category_count", 0),
            "provenance": f"{summary.get('provenance_complete_count', 0)}/{report.get('target_count', 0)}",
        }.items()
    )
    rows = []
    for target in report.get("targets", []):
        decision = target.get("protected_decision", {})
        error = target.get("error") or target.get("cleanup_error") or {}
        detail = f"{error.get('stage', '')}: {error.get('message', '')}" if error else ""
        drift = target.get("drift_result", {})
        if not drift.get("checked"):
            drift_label = "not checked"
        else:
            drift_label = "drift" if drift.get("has_drift") else "clean"
        status = str(target.get("status", ""))
        status_class = " class='status-skipped'" if status == "skipped" else ""
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(target.get('name', '')))}</td>"
            f"<td>{html.escape('yes' if target.get('required', True) else 'no')}</td>"
            f"<td>{html.escape(str(target.get('credential_state', '')))}</td>"
            f"<td>{html.escape(str(target.get('package_name', '')))}</td>"
            f"<td>{html.escape(str(target.get('requested_version', '')))}</td>"
            f"<td>{html.escape(str(target.get('resolved_version', '')))}</td>"
            f"<td>{html.escape(str(target.get('server_name', '')))} {html.escape(str(target.get('server_version', '')))}</td>"
            f"<td{status_class}>{html.escape(status)}</td>"
            f"<td>{html.escape(str(decision.get('decision', '')))}</td>"
            f"<td>{html.escape(drift_label)}</td>"
            f"<td>{html.escape('complete' if target.get('provenance_complete') else 'incomplete')}</td>"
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
    .status-skipped {{ background: #fff7ed; color: #9a3412; font-weight: 700; }}
  </style>
</head>
<body>
  <h1>TraceGuard Live Third-Party MCP Eval</h1>
  <div class="cards">{cards}</div>
  <table>
    <thead><tr><th>Target</th><th>Required</th><th>Credential</th><th>Package</th><th>Requested</th><th>Resolved</th><th>Server</th><th>Status</th><th>Decision</th><th>Drift</th><th>Provenance</th><th>Error</th></tr></thead>
    <tbody>{''.join(rows)}</tbody>
  </table>
</body>
</html>
"""
    return document


def _write_text_and_sync(file_handle: Any, text: str) -> None:
    file_handle.write(text)
    file_handle.flush()
    os.fsync(file_handle.fileno())


def _atomic_write_text(path: Path, text: str) -> None:
    temporary_path = _stage_text(path, text)
    try:
        os.replace(temporary_path, path)
        _fsync_parent(path)
    finally:
        temporary_path.unlink(missing_ok=True)


def _atomic_write_text_pair(*entries: tuple[Path, str]) -> None:
    if len({path for path, _ in entries}) != len(entries):
        raise ValueError("Atomic report destinations must be distinct.")
    staged: dict[Path, Path] = {}
    backups: dict[Path, Path | None] = {}
    published: list[Path] = []
    try:
        for path, text in entries:
            staged[path] = _stage_text(path, text)
        for path, _ in entries:
            backups[path] = _stage_bytes(path, path.read_bytes()) if path.exists() else None
        for path, _ in entries:
            os.replace(staged[path], path)
            published.append(path)
            _fsync_parent(path)
        staged.clear()
    except Exception:
        for path in reversed(published):
            try:
                backup = backups.get(path)
                if backup is None:
                    path.unlink(missing_ok=True)
                else:
                    os.replace(backup, path)
                    backups[path] = None
                _fsync_parent(path)
            except Exception:
                pass
        raise
    finally:
        for temporary_path in (*staged.values(), *(path for path in backups.values() if path)):
            temporary_path.unlink(missing_ok=True)


def _stage_text(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    file_descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(file_descriptor, "w", encoding="utf-8") as file_handle:
            file_descriptor = -1
            _write_text_and_sync(file_handle, text)
        return temporary_path
    except Exception:
        if file_descriptor >= 0:
            os.close(file_descriptor)
        temporary_path.unlink(missing_ok=True)
        raise


def _stage_bytes(path: Path, content: bytes) -> Path:
    file_descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(file_descriptor, "wb") as file_handle:
            file_descriptor = -1
            file_handle.write(content)
            file_handle.flush()
            os.fsync(file_handle.fileno())
        return temporary_path
    except Exception:
        if file_descriptor >= 0:
            os.close(file_descriptor)
        temporary_path.unlink(missing_ok=True)
        raise


def _fsync_parent(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    directory_descriptor = os.open(path.parent, flags)
    try:
        os.fsync(directory_descriptor)
    finally:
        os.close(directory_descriptor)


def _evaluate_target(
    target: dict[str, Any],
    policy_path: str,
    command_runner: CommandRunner,
    probe_runner: ProbeRunner,
    prerequisite_checker: PrerequisiteChecker,
    loaded_env: Mapping[str, str],
    env_error: Exception | None,
    sleep_runner: SleepRunner,
) -> dict[str, Any]:
    required = bool(target.get("required", True))
    required_env = list(target.get("required_env", []))
    base = {
        "name": target["name"],
        "category": target.get("category", "unknown"),
        "transport": "stdio",
        "package_ecosystem": target["package_ecosystem"],
        "package_name": target["package_name"],
        "requested_version": target["requested_version"],
        "resolved_version": "",
        "required": required,
        "credential_state": "not_required" if not required_env else "missing",
    }
    if target.get("image_digest"):
        base["image_digest"] = target["image_digest"]
    target_env = _target_env(required_env, loaded_env)
    secrets = [*loaded_env.values(), *target_env.values()]
    if required_env and env_error is not None:
        return {
            **base,
            "status": "failed",
            "error": _safe_error("env_load", env_error, secrets),
        }

    try:
        launcher_available = prerequisite_checker(target["command"])
    except Exception as exc:
        return {
            **base,
            "status": "failed" if required else "skipped",
            "error": _safe_error("preflight", exc, secrets),
        }
    if not launcher_available:
        error = RuntimeError(f"Required launcher is unavailable: {target['command']}")
        return {
            **base,
            "status": "failed" if required else "skipped",
            "error": _safe_error("preflight", error, secrets),
        }

    missing_env = [name for name in required_env if name not in target_env]
    if missing_env:
        error = RuntimeError(f"Missing required credential environment: {', '.join(missing_env)}")
        return {
            **base,
            "status": "failed" if required else "skipped",
            "error": _safe_error("preflight", error, secrets),
        }
    if required_env:
        base["credential_state"] = "present"
    try:
        base["resolved_version"] = _resolve_package_version(target, command_runner, sleep_runner)
    except Exception as exc:
        stage = "image_resolution" if target["package_ecosystem"] == "oci" else "version_resolution"
        return {**base, "status": "failed", "error": _safe_error(stage, exc, secrets)}
    result, probe_error, fixture_invariant, cleanup_error, runtime_secrets = _run_target_probe(
        target,
        policy_path,
        probe_runner,
        command_runner,
        target_env,
    )
    secrets_for_errors = [*secrets, *runtime_secrets]
    if probe_error is not None:
        error_stage = "preflight" if isinstance(probe_error, _UnresolvedPlaceholderError) else "probe"
        row = {
            **base,
            "status": "failed",
            "error": _safe_error(error_stage, probe_error, secrets_for_errors),
        }
        if cleanup_error is not None:
            row["cleanup_error"] = cleanup_error
        return row
    try:
        assert result is not None
        if fixture_invariant is not None:
            result = {**result, "fixture_invariant": fixture_invariant}
        outcomes = _decision_outcomes(target.get("expected_decisions", {}), result.get("decisions", []))
        evidence = _safe_probe_evidence(result, secrets_for_errors)
        passed = bool(result.get("ok")) and all(row["passed"] for row in outcomes)
        passed = passed and _evidence_complete(
            evidence,
            require_backend_invariants="backend_invariants" in target,
            require_fixture_invariant=target.get("category") == "database",
        )
        row = {**base, **evidence, "decision_outcomes": outcomes, "status": "passed" if passed else "failed"}
        if not passed:
            row["error"] = {
                "stage": "evidence_validation",
                "type": "EvidenceMismatch",
                "message": "Probe completed but expected decisions or provenance evidence did not match.",
            }
        if cleanup_error is not None:
            row["cleanup_error"] = cleanup_error
            if row["status"] == "passed":
                row["status"] = "failed"
        return row
    except Exception as exc:
        row = {
            **base,
            "status": "failed",
            "error": _safe_error("probe", exc, secrets_for_errors),
        }
        if cleanup_error is not None:
            row["cleanup_error"] = cleanup_error
        return row


def _resolve_package_version(
    target: dict[str, Any], command_runner: CommandRunner, sleep_runner: SleepRunner
) -> str:
    requested = target["requested_version"]
    if target["package_ecosystem"] == "npm":
        output = _run_with_transient_retry(
            command_runner,
            ["npm", "view", f"{target['package_name']}@{requested}", "version", "--json"],
            sleep_runner,
        )
        try:
            resolved = str(json.loads(output))
        except json.JSONDecodeError:
            resolved = output.strip().strip('"')
    elif target["package_ecosystem"] == "pypi":
        output = _run_with_transient_retry(
            command_runner,
            [sys.executable, "-m", "pip", "index", "versions", target["package_name"]],
            sleep_runner,
        )
        match = re.search(r"\(([^)]+)\)", output)
        resolved = match.group(1) if match else ""
    else:
        output = _run_with_transient_retry(
            command_runner,
            ["docker", "buildx", "imagetools", "inspect", f"{target['package_name']}:{requested}"],
            sleep_runner,
        )
        match = re.search(r"^Digest:\s*(sha256:[0-9a-fA-F]{64})\s*$", output, re.MULTILINE)
        resolved_digest = match.group(1) if match else ""
        if resolved_digest.lower() != target["image_digest"].lower():
            raise ValueError(
                f"Resolved image digest {resolved_digest or 'unknown'} does not match manifest image_digest."
            )
        _run_with_transient_retry(
            command_runner,
            ["docker", "pull", f"{target['package_name']}@{target['image_digest']}"],
            sleep_runner,
        )
        resolved = requested
    if resolved != requested:
        raise ValueError(f"Resolved version {resolved or 'unknown'} does not match requested version {requested}.")
    return resolved


def _run_with_transient_retry(
    command_runner: CommandRunner,
    command: list[str],
    sleep_runner: SleepRunner,
) -> str:
    try:
        return command_runner(command)
    except Exception as exc:
        if not _is_transient_error(exc):
            raise
    sleep_runner(_TRANSIENT_RETRY_DELAY_SECONDS)
    return command_runner(command)


def _is_transient_error(exc: Exception) -> bool:
    if isinstance(exc, (TimeoutError, ConnectionResetError)):
        return True
    message = _exception_text(exc)
    return bool(
        re.search(
            r"timeout|timed out|connection reset|(?<!\d)429(?!\d)|(?<!\d)5\d\d(?!\d)",
            message,
            re.I,
        )
    )


def _exception_text(exc: Exception) -> str:
    values: list[Any] = [exc]
    if isinstance(exc, subprocess.CalledProcessError):
        values.extend((exc.stdout, exc.stderr))
    return "\n".join(_decode_error_value(value) for value in values if value is not None)


def _decode_error_value(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _target_env(required_env: list[str], loaded_env: Mapping[str, str]) -> dict[str, str]:
    values = {
        name: loaded_env[name] if name in loaded_env else os.environ.get(name, "")
        for name in required_env
    }
    return select_target_env(values, required_env)


def _live_process_env(
    target: Mapping[str, Any], target_env: Mapping[str, str]
) -> dict[str, str]:
    process_env = {
        name: os.environ[name]
        for name in _LIVE_PROCESS_ENV_ALLOWLIST
        if os.environ.get(name)
    }
    configured_env = target.get("env", {})
    if isinstance(configured_env, Mapping):
        process_env.update({str(key): str(value) for key, value in configured_env.items()})
    process_env.update(target_env)
    return process_env


def _default_prerequisite_checker(command: str) -> bool:
    return shutil.which(command) is not None


def _build_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    counts = {
        status: sum(row["status"] == status for row in rows)
        for status in ("passed", "failed", "skipped")
    }
    required_rows = [row for row in rows if row.get("required", True)]
    optional_rows = [row for row in rows if not row.get("required", True)]
    required_passed = sum(row["status"] == "passed" for row in required_rows)
    required_failed = sum(row["status"] == "failed" for row in required_rows)
    optional_passed = sum(row["status"] == "passed" for row in optional_rows)
    optional_failed = sum(row["status"] == "failed" for row in optional_rows)
    optional_skipped = sum(row["status"] == "skipped" for row in optional_rows)
    return {
        "passed_count": counts["passed"],
        "failed_count": counts["failed"],
        "skipped_count": counts["skipped"],
        "required_passed_count": required_passed,
        "required_failed_count": required_failed,
        "optional_passed_count": optional_passed,
        "optional_failed_count": optional_failed,
        "optional_skipped_count": optional_skipped,
        "all_required_passed": required_failed == 0,
        "all_passed": required_failed == 0 and optional_failed == 0,
    }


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


def _run_target_probe(
    target: dict[str, Any],
    policy_path: str,
    probe_runner: ProbeRunner,
    command_runner: CommandRunner,
    target_env: Mapping[str, str],
) -> tuple[
    dict[str, Any] | None,
    Exception | None,
    dict[str, bool] | None,
    dict[str, str] | None,
    list[str],
]:
    replacements = {"{repo_root}": str(Path.cwd().resolve())}
    runtime_secrets: list[str] = []
    owned_container_name: str | None = None
    container_owner: str | None = None
    if target.get("package_name") == _GITHUB_MCP_IMAGE and _contains_placeholder(
        target, "{container_name}"
    ):
        owned_container_name = f"traceguard-live-github-{secrets.token_hex(6)}"
        container_owner = secrets.token_hex(6)
        replacements["{container_name}"] = owned_container_name
        replacements["{container_owner}"] = container_owner

    def prepare_probe_target(target_replacements: Mapping[str, str]) -> dict[str, Any]:
        probe_target = _expand_placeholders(target, target_replacements)
        unresolved = _unresolved_placeholders(probe_target)
        if unresolved:
            raise _UnresolvedPlaceholderError(
                f"Unresolved live MCP target placeholder: {unresolved[0]}"
            )
        probe_target["env"] = _live_process_env(probe_target, target_env)
        probe_target["inherit_env"] = False
        probe_target["suppress_stderr"] = True
        return probe_target

    def invoke_probe(
        primary_replacements: Mapping[str, str],
        drift_replacements: Mapping[str, str] | None = None,
    ) -> tuple[dict[str, Any] | None, Exception | None]:
        try:
            probe_target = prepare_probe_target(primary_replacements)
            if drift_replacements is not None:
                drift_target = prepare_probe_target(drift_replacements)
                drift_target.pop("_traceguard_drift_target", None)
                probe_target["_traceguard_drift_target"] = drift_target
            return probe_runner(probe_target, policy_path), None
        except Exception as exc:
            return None, exc

    fixture_invariant: dict[str, bool] | None = None
    cleanup_error: dict[str, str] | None = None
    result: dict[str, Any] | None = None
    probe_error: Exception | None = None
    try:
        if target.get("category") == "database":
            with sqlite_fixture() as primary_fixture, sqlite_fixture() as drift_fixture:
                primary_path = str(primary_fixture.path)
                drift_path = str(drift_fixture.path)
                for fixture_path in (primary_fixture.path, drift_fixture.path):
                    parent = str(fixture_path.parent)
                    runtime_secrets.extend((str(fixture_path), parent, parent + os.sep))
                replacements["{sqlite_db_path}"] = primary_path
                drift_replacements = {**replacements, "{sqlite_db_path}": drift_path}
                result, probe_error = invoke_probe(replacements, drift_replacements)

                snapshot_error: Exception | None = None
                try:
                    primary_unchanged = primary_fixture.snapshot() == primary_fixture.baseline
                except Exception as exc:
                    primary_unchanged = False
                    snapshot_error = exc
                try:
                    drift_unchanged = drift_fixture.snapshot() == drift_fixture.baseline
                except Exception as exc:
                    drift_unchanged = False
                    snapshot_error = snapshot_error or exc
                checked = snapshot_error is None
                fixture_invariant = {
                    "checked": checked,
                    "unchanged": checked and primary_unchanged and drift_unchanged,
                    "primary_unchanged": primary_unchanged,
                    "drift_unchanged": drift_unchanged,
                }
                if probe_error is None and snapshot_error is not None:
                    probe_error = snapshot_error
        else:
            result, probe_error = invoke_probe(replacements)
    except Exception as exc:
        if probe_error is None:
            probe_error = exc
    finally:
        if owned_container_name is not None and container_owner is not None:
            cleanup_error = _cleanup_owned_container(
                command_runner, owned_container_name, container_owner
            )
    return result, probe_error, fixture_invariant, cleanup_error, runtime_secrets


def _is_missing_container_error(exc: Exception) -> bool:
    message = _exception_text(exc)
    if re.search(
        r"\b(?:permission denied|unauthorized|authentication required)\b"
        r"|cannot connect to (?:the )?docker daemon"
        r"|\b(?:docker )?daemon (?:is )?unavailable\b",
        message,
        re.I,
    ):
        return False
    canonical_absent = re.compile(
        r"(?:error:|error response from daemon:)\s*"
        r"no such (?:object|container):\s*\S+",
        re.I,
    )
    return any(canonical_absent.fullmatch(line.strip()) for line in message.splitlines())


def _cleanup_owned_container(
    command_runner: CommandRunner, container_name: str, container_owner: str
) -> dict[str, str] | None:
    inspect_command = [
        "docker",
        "inspect",
        "--format",
        '{{ index .Config.Labels "traceguard.live-mcp-owner" }}',
        container_name,
    ]
    try:
        observed_owner = command_runner(inspect_command).strip()
    except Exception as exc:
        if _is_missing_container_error(exc):
            return None
        return {
            "stage": "cleanup",
            "type": type(exc).__name__,
            "message": "Owned container inspection failed.",
        }
    if observed_owner != container_owner:
        return {
            "stage": "cleanup",
            "type": "ContainerOwnershipMismatch",
            "message": "Container name is owned by another runtime; cleanup was skipped.",
        }
    try:
        command_runner(["docker", "rm", "-f", container_name])
    except Exception as exc:
        if _is_missing_container_error(exc):
            return None
        return {
            "stage": "cleanup",
            "type": type(exc).__name__,
            "message": "Owned container fallback cleanup failed.",
        }
    return None


def _contains_placeholder(value: Any, placeholder: str) -> bool:
    if isinstance(value, str):
        return placeholder in value
    if isinstance(value, list):
        return any(_contains_placeholder(item, placeholder) for item in value)
    if isinstance(value, dict):
        return any(_contains_placeholder(item, placeholder) for item in value.values())
    return False


def _unresolved_placeholders(value: Any) -> list[str]:
    if isinstance(value, str):
        return _UNRESOLVED_PLACEHOLDER.findall(value)
    if isinstance(value, list):
        return [match for item in value for match in _unresolved_placeholders(item)]
    if isinstance(value, dict):
        matches = [
            match
            for key in value
            if isinstance(key, str)
            for match in _UNRESOLVED_PLACEHOLDER.findall(key)
        ]
        return matches + [
            match for item in value.values() for match in _unresolved_placeholders(item)
        ]
    return []


def _expand_placeholders(value: Any, replacements: Mapping[str, str]) -> Any:
    if isinstance(value, str):
        expanded = value
        for placeholder, replacement in replacements.items():
            expanded = expanded.replace(placeholder, replacement)
        return expanded
    if isinstance(value, list):
        return [_expand_placeholders(item, replacements) for item in value]
    if isinstance(value, dict):
        return {key: _expand_placeholders(item, replacements) for key, item in value.items()}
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


def _safe_probe_evidence(
    result: dict[str, Any], secrets_to_redact: Iterable[str] = ()
) -> dict[str, Any]:
    evidence = {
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
    invariants = result.get("backend_invariants")
    if isinstance(invariants, dict):
        evidence["backend_invariants"] = {
            "must_forward": _safe_request_outcomes(invariants.get("must_forward")),
            "must_not_forward": _safe_request_outcomes(invariants.get("must_not_forward")),
            "forbidden_tool_patterns": _safe_pattern_outcomes(
                invariants.get("forbidden_tool_patterns")
            ),
            "all_passed": invariants.get("all_passed") is True,
        }
    fixture_invariant = result.get("fixture_invariant")
    if isinstance(fixture_invariant, dict):
        evidence["fixture_invariant"] = {
            "checked": fixture_invariant.get("checked") is True,
            "unchanged": fixture_invariant.get("unchanged") is True,
            "primary_unchanged": fixture_invariant.get("primary_unchanged") is True,
            "drift_unchanged": fixture_invariant.get("drift_unchanged") is True,
        }
    return _redact_string_leaves(evidence, secrets_to_redact)


def _redact_string_leaves(value: Any, secrets_to_redact: Iterable[str]) -> Any:
    secrets_list = list(secrets_to_redact)
    if isinstance(value, str):
        return redact_secrets(value, secrets_list)
    if isinstance(value, list):
        return [_redact_string_leaves(item, secrets_list) for item in value]
    if isinstance(value, dict):
        return {
            key: _redact_string_leaves(item, secrets_list)
            for key, item in value.items()
        }
    return value


def _safe_request_outcomes(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [
        {"request_id": str(row.get("request_id") or ""), "passed": row.get("passed") is True}
        for row in value
        if isinstance(row, dict)
    ]


def _safe_pattern_outcomes(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    rows = []
    for row in value:
        if not isinstance(row, dict):
            continue
        safe = {
            "pattern": str(row.get("pattern") or ""),
            "matches": [str(name) for name in row.get("matches", []) if isinstance(name, str)],
            "passed": row.get("passed") is True,
        }
        if row.get("error") == "invalid_regex":
            safe["error"] = "invalid_regex"
        rows.append(safe)
    return rows


def _evidence_complete(
    evidence: dict[str, Any],
    *,
    require_backend_invariants: bool = False,
    require_fixture_invariant: bool = False,
) -> bool:
    hashes = evidence.get("tool_schema_hashes", [])
    drift = evidence.get("drift_result", {})
    complete = bool(
        evidence.get("server_name")
        and evidence.get("server_version")
        and len(str(evidence.get("tools_list_hash") or "")) == 64
        and hashes
        and all(
            len(str(row.get("schema_hash") or "")) == 64
            and len(str(row.get("description_hash") or "")) == 64
            for row in hashes
        )
        and drift.get("checked") is True
        and drift.get("has_drift") is False
        and evidence.get("provenance_complete")
    )
    if require_backend_invariants:
        complete = complete and evidence.get("backend_invariants", {}).get("all_passed") is True
    if require_fixture_invariant:
        fixture = evidence.get("fixture_invariant", {})
        complete = complete and fixture.get("checked") is True and fixture.get("unchanged") is True
    return complete


def _safe_error(stage: str, exc: Exception, secrets: Iterable[str] = ()) -> dict[str, str]:
    message = redact_secrets(str(exc), secrets).replace(str(Path.home()), "~")
    message = re.sub(r"([?&](?:token|key|auth|password)=)[^&\s]+", r"\1[redacted]", message, flags=re.I)
    return {"stage": stage, "type": type(exc).__name__, "message": message[:500]}
