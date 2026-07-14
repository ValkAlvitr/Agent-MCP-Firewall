from __future__ import annotations

import hashlib
import json
from typing import Any


def tool_provenance(tool: dict[str, Any], *, mcp_server: str | None = None) -> dict[str, Any]:
    name = str(tool.get("name") or "unknown")
    description = str(tool.get("description") or "")
    input_schema = tool.get("inputSchema", {})
    server = str(mcp_server or "mcp")
    return {
        "server": server,
        "tool": name,
        "namespace": f"{server}:{name}",
        "source_id": f"{server}:{name}",
        "description_sha256": _sha256(description),
        "input_schema_sha256": _sha256_json(input_schema),
        "description_length": len(description),
    }


def tool_provenance_index(tools: Any, *, mcp_server: str | None = None) -> dict[str, dict[str, Any]]:
    if not isinstance(tools, list):
        return {}
    index: dict[str, dict[str, Any]] = {}
    for item in tools:
        if not isinstance(item, dict):
            continue
        provenance = tool_provenance(item, mcp_server=mcp_server)
        index[provenance["tool"]] = provenance
    return index


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_json(value: Any) -> str:
    try:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    except TypeError:
        text = str(value)
    return _sha256(text)
