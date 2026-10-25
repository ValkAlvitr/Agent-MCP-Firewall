"""Loader and validator for the frozen P1-2 Agent/MCP support matrix.

The matrix is the single source of truth for versions, upstream integrity,
image digests, and the exact official filesystem tool schemas. Each tool's
canonical JSON Schema is embedded so drift is detectable offline: the loader
recomputes its SHA-256 and refuses a mismatched ``input_schema_sha256``.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

SUPPORT_SCHEMA = "traceguard_agent_mcp_support.v1"
EXPECTED_TOOLS = ("read_text_file", "write_file")
EXPECTED_CAPABILITIES = ("fs.read", "fs.write")
EXPECTED_REQUIRED = {"read_text_file": ("path",), "write_file": ("path", "content")}
EXPECTED_TOOL_CAPABILITY = {"read_text_file": "fs.read", "write_file": "fs.write"}


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def schema_sha256(schema: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(schema).encode("utf-8")).hexdigest()


def _require_hex64(value: Any, what: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(
            char not in "0123456789abcdef" for char in value):
        raise ValueError(f"{what} must be a lowercase 64-hex digest")
    return value


def _require_npm_integrity(value: Any, what: str) -> str:
    if (not isinstance(value, str) or not value.startswith("sha512-")
            or len(value) != len("sha512-") + 88 or value.endswith("====")
            or value[7:-2].strip("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")):
        raise ValueError(f"{what} must be a sha512 npm integrity with base64 payload")
    return value


def _require_image_digest(value: Any, what: str) -> str:
    if not isinstance(value, str) or "@sha256:" not in value:
        raise ValueError(f"{what} must be an image@sha256 digest reference")
    name, _, digest = value.partition("@sha256:")
    if not name or len(digest) != 64 or any(
            char not in "0123456789abcdef" for char in digest):
        raise ValueError(f"{what} must be an image@sha256 digest reference")
    return value


def _reject_latest(value: Any) -> None:
    if isinstance(value, str) and "latest" in value.lower():
        raise ValueError("support matrix must not contain floating 'latest' references")
    if isinstance(value, dict):
        for item in value.values():
            _reject_latest(item)
    elif isinstance(value, list):
        for item in value:
            _reject_latest(item)


def load_support_matrix(path: str | Path) -> dict[str, Any]:
    raw = Path(path).read_text(encoding="utf-8")
    matrix = json.loads(raw)
    if not isinstance(matrix, dict):
        raise ValueError("support matrix must be a JSON object")
    if matrix.get("schema_version") != SUPPORT_SCHEMA:
        raise ValueError(f"schema_version must be {SUPPORT_SCHEMA}")
    _reject_latest(matrix)

    agent = matrix.get("agent")
    if not isinstance(agent, dict) or agent.get("framework") != "langgraph":
        raise ValueError("agent.framework must be langgraph")
    for field in ("framework_version", "langchain_version", "model_adapter",
                  "model_adapter_version", "model_adapter_mode"):
        if not isinstance(agent.get(field), str) or not agent[field].strip():
            raise ValueError(f"agent.{field} is required")

    mcp = matrix.get("mcp")
    if not isinstance(mcp, dict):
        raise ValueError("mcp section is required")
    if mcp.get("protocol") != "2025-06-18":
        raise ValueError("mcp.protocol must be 2025-06-18")
    if mcp.get("package") != "@modelcontextprotocol/server-filesystem":
        raise ValueError("mcp.package must be the official filesystem server")
    if not isinstance(mcp.get("version"), str) or not mcp["version"].strip():
        raise ValueError("mcp.version is required")
    _require_npm_integrity(mcp.get("npm_integrity"), "mcp.npm_integrity")
    if not isinstance(mcp.get("bridge_version"), str) or not mcp["bridge_version"].strip():
        raise ValueError("mcp.bridge_version is required")
    _require_npm_integrity(mcp.get("bridge_integrity"), "mcp.bridge_integrity")
    _require_image_digest(mcp.get("node_base_image"), "mcp.node_base_image")
    for field in ("server_info_name", "server_info_version"):
        if not isinstance(mcp.get(field), str) or not mcp[field].strip():
            raise ValueError(f"mcp.{field} is required")

    if tuple(matrix.get("tools") or ()) != EXPECTED_TOOLS:
        raise ValueError(f"tools must be exactly {list(EXPECTED_TOOLS)}")
    if tuple(matrix.get("capabilities") or ()) != EXPECTED_CAPABILITIES:
        raise ValueError(f"capabilities must be exactly {list(EXPECTED_CAPABILITIES)}")

    details = matrix.get("tool_details")
    if not isinstance(details, dict) or set(details) != set(EXPECTED_TOOLS):
        raise ValueError("tool_details must cover exactly the selected tools")
    for name in EXPECTED_TOOLS:
        entry = details.get(name)
        if not isinstance(entry, dict):
            raise ValueError(f"tool_details.{name} is required")
        if entry.get("capability") != EXPECTED_TOOL_CAPABILITY[name]:
            raise ValueError(f"tool_details.{name}.capability is unexpected")
        schema = entry.get("input_schema")
        if not isinstance(schema, dict):
            raise ValueError(f"tool_details.{name}.input_schema is required")
        digest = _require_hex64(entry.get("input_schema_sha256"),
                                f"tool_details.{name}.input_schema_sha256")
        if schema_sha256(schema) != digest:
            raise ValueError(f"tool_details.{name} schema drift: hash does not match embedded schema")
        if tuple(schema.get("required") or ()) != EXPECTED_REQUIRED[name]:
            raise ValueError(f"tool_details.{name}.input_schema required arguments are unexpected")
        if tuple(entry.get("required_arguments") or ()) != EXPECTED_REQUIRED[name]:
            raise ValueError(f"tool_details.{name}.required_arguments are unexpected")

    _require_hex64(matrix.get("policy_sha256"), "policy_sha256")
    model = matrix.get("model")
    if not isinstance(model, dict) or not isinstance(model.get("endpoint_env"), str):
        raise ValueError("model.endpoint_env is required")
    return matrix
