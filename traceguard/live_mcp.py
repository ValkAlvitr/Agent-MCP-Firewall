from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any


_EXACT_VERSION = re.compile(r"^[0-9]+(?:\.[0-9]+){1,3}(?:[-+][0-9A-Za-z.-]+)?$")


def load_live_manifest(path: str | Path) -> list[dict[str, Any]]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Live MCP manifest must be a JSON object.")
    return validate_live_manifest(payload)


def validate_live_manifest(payload: dict[str, Any]) -> list[dict[str, Any]]:
    if payload.get("schema_version") != "live_mcp_targets.v1":
        raise ValueError("Live MCP manifest schema_version must be live_mcp_targets.v1.")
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
        if ecosystem not in {"npm", "pypi"}:
            raise ValueError(f"Live MCP target {name} has unsupported package ecosystem: {ecosystem}")
        package_name = str(row.get("package_name") or "").strip()
        version = str(row.get("requested_version") or "").strip()
        if not package_name or not _EXACT_VERSION.fullmatch(version):
            raise ValueError(f"Live MCP target {name} requires an exact version.")

        command = str(row.get("command") or "").strip()
        args = row.get("args")
        if not command or not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
            raise ValueError(f"Live MCP target {name} requires a command and string args.")
        launcher = " ".join([command, *args])
        version_pin = f"{package_name}@{version}" if ecosystem == "npm" else f"{package_name}=={version}"
        if version_pin not in launcher:
            raise ValueError(f"Live MCP target {name} launcher must contain exact package version {version_pin}.")

        row["transport"] = "stdio"
        row["package_ecosystem"] = ecosystem
        row["package_name"] = package_name
        row["requested_version"] = version
        rows.append(row)
    return rows
