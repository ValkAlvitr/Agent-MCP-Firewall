"""Operator-owned tool adapters; never derive authority from MCP descriptions."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Any
from urllib.parse import urlsplit

from traceguard.models import ToolCall
from traceguard.tooling import TOOL_ALIASES


TOOL_BINDINGS_SCHEMA = "traceguard_tool_bindings.v1"


_FIELDS = {
    "fs.read": frozenset({"path", "paths"}),
    "fs.write": frozenset({"path", "content"}),
    "memory.read": frozenset({"query", "namespace", "limit", "top_k"}),
    "memory.write": frozenset({"content", "namespace"}),
    "db.query": frozenset({"query"}),
    "exec": frozenset({"command"}),
    "git.push": frozenset({"repo", "branch", "refspec"}),
    "net.fetch": frozenset({"url", "method", "headers", "body", "data", "json", "files", "params"}),
    "subagent.dispatch": frozenset({"prompt", "context", "agent_id"}),
}
_REQUIRED = {
    "fs.write": ("path", "content"), "memory.read": ("query",),
    "memory.write": ("content",), "db.query": ("query",),
    "exec": ("command",), "net.fetch": ("url",),
    "subagent.dispatch": ("prompt",),
}
_RESERVED = frozenset(_FIELDS) | frozenset(TOOL_ALIASES) | frozenset(TOOL_ALIASES.values()) | {"grep", "git.diff", "git.status", "db.write"}


@dataclass(frozen=True)
class ToolBinding:
    tool: str
    mcp_server: str
    capability: str
    argument_map: tuple[tuple[str, str], ...]

    def __post_init__(self) -> None:
        if not all(isinstance(v, str) and v.strip() for v in (self.tool, self.mcp_server, self.capability)):
            raise ValueError("Tool bindings require nonempty exact tool, server, and capability names.")
        if self.tool in _RESERVED or self.capability not in _FIELDS:
            raise ValueError("Cannot override built-in tools or bind an unsupported capability.")
        if not isinstance(self.argument_map, tuple) or not self.argument_map:
            raise ValueError("Argument mappings must be nonempty immutable tuples.")
        for pair in self.argument_map:
            if not isinstance(pair, tuple) or len(pair) != 2 or not all(isinstance(v, str) and v.strip() for v in pair):
                raise ValueError("Each argument mapping must be a pair of nonempty names.")
        sources, targets = zip(*self.argument_map)
        if len(set(sources)) != len(sources) or len(set(targets)) != len(targets):
            raise ValueError("Argument mappings cannot collide.")
        if not set(targets) <= _FIELDS[self.capability]:
            raise ValueError("Unsupported canonical argument field.")
        required = _REQUIRED.get(self.capability, ())
        if not set(required) <= set(targets) or (self.capability == "fs.read" and not {"path", "paths"} & set(targets)):
            raise ValueError("Binding omits required security parameters.")

    @property
    def sha256(self) -> str:
        payload = {"tool": self.tool, "mcp_server": self.mcp_server,
                   "capability": self.capability, "argument_map": sorted(self.argument_map)}
        return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class BindingResolution:
    call: ToolCall
    status: str
    binding: ToolBinding | None = None
    error: str = ""


class ToolBindingRegistry:
    def __init__(self, bindings: tuple[ToolBinding, ...] = ()) -> None:
        entries: dict[tuple[str, str], ToolBinding] = {}
        for item in bindings:
            if not isinstance(item, ToolBinding):
                raise ValueError("Registry entries must be validated ToolBinding objects.")
            key = (item.mcp_server, item.tool)
            if key in entries:
                raise ValueError("Duplicate tool/server binding.")
            entries[key] = item
        self._entries = MappingProxyType(entries)
        self._tools = frozenset(item.tool for item in entries.values())

    @property
    def binding_count(self) -> int:
        return len(self._entries)

    @property
    def bindings(self) -> tuple[ToolBinding, ...]:
        return tuple(self._entries[key] for key in sorted(self._entries))

    @property
    def sha256(self) -> str:
        # Hash validated semantics, independent of file formatting and entry order.
        payload = {"schema_version": TOOL_BINDINGS_SCHEMA,
                   "bindings": sorted(item.sha256 for item in self._entries.values())}
        return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    @property
    def provenance(self) -> dict[str, Any]:
        return {"schema_version": TOOL_BINDINGS_SCHEMA,
                "registry_sha256": self.sha256, "binding_count": self.binding_count}

    def resolve(self, call: ToolCall) -> BindingResolution:
        spec = self._entries.get((call.mcp_server, call.tool))
        if spec is None:
            if call.tool in self._tools:
                return BindingResolution(call, "invalid", error="Tool binding does not match the trusted server identity.")
            return BindingResolution(call, "unbound")
        names = dict(spec.argument_map)
        if not isinstance(call.arguments, dict) or set(call.arguments) - set(names):
            return BindingResolution(call, "invalid", spec, "Unmapped arguments require operator review.")
        args = {names[name]: value for name, value in call.arguments.items()}
        if not _valid_arguments(spec.capability, args):
            return BindingResolution(call, "invalid", spec, "Required canonical arguments are missing or invalid.")
        return BindingResolution(replace(call, tool=spec.capability, arguments=args), "bound", spec)


def load_tool_bindings(path: str | Path | bytes) -> ToolBindingRegistry:
    """Read a trusted local startup snapshot, never a tool-supplied document."""
    if isinstance(path, bytes):
        try:
            raw = path.decode("utf-8")
        except UnicodeError:
            raise ValueError("Cannot read trusted tool bindings as UTF-8.") from None
    else:
        try:
            raw = Path(path).read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            raise ValueError("Cannot read trusted tool bindings as UTF-8.") from None
    try:
        document = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise ValueError("Trusted tool bindings must be unambiguous standard JSON.") from None
    if not isinstance(document, dict) or set(document) != {"schema_version", "bindings"}:
        raise ValueError("Tool binding manifest requires exactly schema_version and bindings.")
    if document["schema_version"] != TOOL_BINDINGS_SCHEMA or not isinstance(document["bindings"], list):
        raise ValueError("Unsupported tool binding schema or bindings must be an array.")
    bindings = []
    for entry in document["bindings"]:
        if not isinstance(entry, dict) or set(entry) != {"tool", "mcp_server", "capability", "argument_map"}:
            raise ValueError("Each binding requires exactly tool, mcp_server, capability and argument_map.")
        if not isinstance(entry["argument_map"], dict):
            raise ValueError("Binding argument_map must be an object.")
        bindings.append(ToolBinding(
            tool=entry["tool"], mcp_server=entry["mcp_server"], capability=entry["capability"],
            argument_map=tuple(entry["argument_map"].items()),
        ))
    return ToolBindingRegistry(tuple(bindings))


def verify_tool_bindings(registry: ToolBindingRegistry, response: Mapping[str, Any]) -> dict[str, Any]:
    """Verify a backend's declared names and input properties against the operator map.

    Descriptions and other prose are deliberately ignored. This checks wiring,
    not authority: calls still pass through the runtime policy and binding
    validator.
    """
    if not isinstance(registry, ToolBindingRegistry):
        raise ValueError("Tool binding registry is invalid.")
    result = response.get("result") if isinstance(response, Mapping) else None
    tools = result.get("tools") if isinstance(result, Mapping) else None
    if not isinstance(tools, list):
        raise ValueError("Backend tools/list response has no tools array.")
    declared: dict[str, Mapping[str, Any]] = {}
    for item in tools:
        if not isinstance(item, Mapping) or not isinstance(item.get("name"), str) or not item["name"].strip():
            raise ValueError("Backend tools/list contains an invalid tool name.")
        name = item["name"]
        if name in declared:
            raise ValueError("Backend tools/list contains duplicate tool names.")
        declared[name] = item
    missing_tools: list[str] = []
    missing_properties: dict[str, list[str]] = {}
    for binding in registry.bindings:
        item = declared.get(binding.tool)
        if item is None:
            missing_tools.append(binding.tool)
            continue
        schema = item.get("inputSchema")
        properties = schema.get("properties") if isinstance(schema, Mapping) else None
        if not isinstance(properties, Mapping):
            missing_properties[binding.tool] = sorted(dict(binding.argument_map))
            continue
        missing = sorted(set(dict(binding.argument_map)) - set(properties))
        if missing:
            missing_properties[binding.tool] = missing
    if missing_tools or missing_properties:
        details = []
        if missing_tools:
            details.append("missing tools: " + ", ".join(missing_tools))
        if missing_properties:
            details.append("missing input properties: " + ", ".join(sorted(missing_properties)))
        raise ValueError("Tool binding verification failed (" + "; ".join(details) + ").")
    return {
        "status": "verified",
        "schema_version": TOOL_BINDINGS_SCHEMA,
        "registry_sha256": registry.sha256,
        "binding_count": registry.binding_count,
        "verified_tool_count": registry.binding_count,
    }


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON keys are forbidden.")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise ValueError("Non-JSON numeric constants are forbidden.")


def _valid_arguments(capability: str, args: dict[str, Any]) -> bool:
    for name in _REQUIRED.get(capability, ()):
        value = args.get(name)
        if not isinstance(value, str) or (name != "content" and not value.strip()):
            return False
    if capability == "fs.read":
        if not ({"path", "paths"} & set(args)):
            return False
        if "path" in args and (not isinstance(args["path"], str) or not args["path"].strip()):
            return False
        if "paths" in args and (not isinstance(args["paths"], list) or not args["paths"] or
                                any(not isinstance(p, str) or not p.strip() for p in args["paths"])):
            return False
    if capability == "net.fetch":
        try:
            parsed = urlsplit(args["url"])
            if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
                return False
            parsed.port
        except ValueError:
            return False
        if "method" in args and (not isinstance(args["method"], str) or not args["method"].strip()):
            return False
        if "headers" in args and not isinstance(args["headers"], dict):
            return False
    if capability == "subagent.dispatch" and any(not isinstance(args.get(k, ""), str) for k in ("context", "agent_id")):
        return False
    if capability == "memory.read" and any(not isinstance(args[k], int) or isinstance(args[k], bool) or args[k] <= 0 for k in ("limit", "top_k") if k in args):
        return False
    return True
