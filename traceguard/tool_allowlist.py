"""Strict operator-owned MCP tool allowlist for gateway sessions.

Distinct from ``tool_bindings.v1`` (custom-name remapping): this manifest
freezes the exact official backend identity and the exact tool names and
JSON Schemas the operator has selected. With strict mode configured the
gateway hides unselected tools from ``tools/list`` output, refuses the
session when the backend inventory drifts from the frozen schemas, and
rejects direct ``tools/call`` attempts for unlisted tools before any
backend interaction.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

ALLOWLIST_SCHEMA = "traceguard_mcp_tool_allowlist.v1"
ALLOWED_CAPABILITIES = frozenset({"fs.read", "fs.write"})
_TOOL_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_schema_digest(schema: Any) -> str:
    import hashlib
    return hashlib.sha256(canonical_json(schema).encode("utf-8")).hexdigest()


_canonical = canonical_json


@dataclass(frozen=True)
class AllowedTool:
    name: str
    capability: str
    input_schema: dict[str, Any]
    input_schema_sha256: str
    required_arguments: tuple[str, ...]


@dataclass(frozen=True)
class ToolAllowlist:
    mcp_server: str
    tools: tuple[AllowedTool, ...]

    def get(self, name: str) -> AllowedTool | None:
        return next((tool for tool in self.tools if tool.name == name), None)

    @property
    def names(self) -> frozenset[str]:
        return frozenset(tool.name for tool in self.tools)


def load_tool_allowlist(path: str | Path) -> ToolAllowlist:
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ValueError(f"tool allowlist unreadable: {error}") from None
    if not isinstance(document, dict) or set(document) != {
            "schema_version", "mcp_server", "tools"}:
        raise ValueError("tool allowlist requires exactly schema_version, mcp_server and tools")
    if document["schema_version"] != ALLOWLIST_SCHEMA:
        raise ValueError(f"tool allowlist schema_version must be {ALLOWLIST_SCHEMA}")
    server = document["mcp_server"]
    if not isinstance(server, str) or not server.strip():
        raise ValueError("tool allowlist mcp_server is required")
    rows = document["tools"]
    if not isinstance(rows, list) or not rows:
        raise ValueError("tool allowlist requires a non-empty tools list")
    tools: list[AllowedTool] = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != {
                "name", "capability", "input_schema", "input_schema_sha256",
                "required_arguments"}:
            raise ValueError("each allowlist tool requires exactly name, capability, "
                             "input_schema, input_schema_sha256 and required_arguments")
        name = row["name"]
        if not isinstance(name, str) or not _TOOL_NAME.fullmatch(name):
            raise ValueError(f"invalid allowlist tool name: {name!r}")
        if row["capability"] not in ALLOWED_CAPABILITIES:
            raise ValueError(f"allowlist capability for {name} must be fs.read or fs.write")
        schema = row["input_schema"]
        if not isinstance(schema, dict) or not isinstance(schema.get("properties"), dict):
            raise ValueError(f"allowlist input_schema for {name} must be an object schema")
        digest = row["input_schema_sha256"]
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError(f"allowlist input_schema_sha256 for {name} must be 64-hex")
        if hashlib.sha256(_canonical(schema).encode("utf-8")).hexdigest() != digest:
            raise ValueError(f"allowlist schema drift for {name}: hash does not match schema")
        required = row["required_arguments"]
        if (not isinstance(required, list) or not required
                or any(not isinstance(item, str) for item in required)
                or tuple(schema.get("required") or ()) != tuple(required)):
            raise ValueError(f"allowlist required_arguments for {name} must match the schema")
        if any(tool.name == name for tool in tools):
            raise ValueError(f"duplicate allowlist tool name: {name}")
        tools.append(AllowedTool(name, row["capability"], schema, digest, tuple(required)))
    return ToolAllowlist(server, tuple(tools))


def verify_backend_inventory(allowlist: ToolAllowlist, response: Mapping[str, Any]) -> list[str]:
    """Fail closed unless every selected tool is present with the frozen schema.

    Returns the names hidden from the caller (present upstream, unselected).
    """
    result = response.get("result") if isinstance(response, Mapping) else None
    tools = result.get("tools") if isinstance(result, Mapping) else None
    if not isinstance(tools, list):
        raise ValueError("compatibility_mismatch: backend tools/list has no tools array")
    upstream: dict[str, Any] = {}
    for item in tools:
        if isinstance(item, Mapping) and isinstance(item.get("name"), str):
            upstream[item["name"]] = item
    for tool in allowlist.tools:
        item = upstream.get(tool.name)
        if item is None:
            raise ValueError(f"compatibility_mismatch: selected tool {tool.name} is missing upstream")
        schema = item.get("inputSchema")
        if not isinstance(schema, dict):
            raise ValueError(f"compatibility_mismatch: tool {tool.name} has no inputSchema")
        digest = hashlib.sha256(_canonical(schema).encode("utf-8")).hexdigest()
        if digest != tool.input_schema_sha256:
            raise ValueError(f"compatibility_mismatch: tool {tool.name} input schema drifted")
    return sorted(set(upstream) - allowlist.names)


def filter_tools_response(response: dict[str, Any], allowlist: ToolAllowlist) -> dict[str, Any]:
    """Return the response with only the exact allowlisted tools visible."""
    filtered = json.loads(json.dumps(response))
    result = filtered.get("result")
    if isinstance(result, dict) and isinstance(result.get("tools"), list):
        result["tools"] = [tool for tool in result["tools"]
                           if isinstance(tool, dict) and tool.get("name") in allowlist.names]
    return filtered
