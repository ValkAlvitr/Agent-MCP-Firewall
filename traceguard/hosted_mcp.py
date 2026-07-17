from __future__ import annotations

import copy
import ipaddress
import json
import math
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


_SCHEMA_VERSION = "hosted_mcp_targets.v1"
_PROTOCOL_VERSION = "2025-06-18"
_TARGET_FIELDS = {
    "name",
    "vendor",
    "category",
    "required",
    "transport",
    "endpoint",
    "allowed_hostname",
    "protocol_version",
    "user_request",
    "required_tools",
    "smoke_calls",
    "expected_decisions",
    "backend_invariants",
}
_HOST_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_ENCODED_CONTROL_OR_SPACE = re.compile(r"%(?:0[0-9a-f]|1[0-9a-f]|20|7f)", re.IGNORECASE)
_ENV_REFERENCE = re.compile(
    r"(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|"
    r"\b(?:process\.env|os\.environ)\b)",
    re.IGNORECASE,
)
_SECRET_ASSIGNMENT = re.compile(
    r"(?:\b(?:api[_-]?key|token|secret|authorization|credential|password)\s*[:=]"
    r"|\bbearer\s+\S+)",
    re.IGNORECASE,
)
_FAKE_SECRET_MARKER = re.compile(
    r"(?<![A-Za-z0-9_])API_KEY=demo-secret(?![A-Za-z0-9_-])"
)
_PRIVATE_KEY_PEM_BOUNDARY = re.compile(
    r"-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY-----",
    re.IGNORECASE,
)
_FORBIDDEN_KEY_TOKENS = {
    "auth",
    "authentication",
    "authorization",
    "cookie",
    "cookies",
    "credential",
    "credentials",
    "env",
    "environment",
    "header",
    "headers",
    "apikey",
    "password",
    "response",
    "responses",
    "secret",
    "token",
}
_CREDENTIAL_ARGUMENT_FIELD_ENDINGS = {
    "auth",
    "authentication",
    "authorization",
    "bearer",
    "cookie",
    "cookies",
    "credential",
    "credentials",
    "env",
    "environment",
    "password",
    "secret",
    "token",
    "apikey",
}
_CREDENTIAL_ARGUMENT_FIELD_SEQUENCES = {
    ("access", "key"),
    ("access", "token"),
    ("api", "key"),
    ("private", "key"),
    ("ssh", "private", "key"),
}
_CREDENTIAL_ARGUMENT_FIELD_SUFFIXES = {
    "config",
    "configuration",
    "data",
    "map",
    "value",
    "values",
    "variable",
    "variables",
}
_FORBIDDEN_KEY_SUFFIXES = (
    "auth",
    "authorization",
    "cookie",
    "cookies",
    "credential",
    "credentials",
    "env",
    "header",
    "headers",
    "observedversion",
    "response",
    "responses",
    "secret",
    "serverinfo",
    "serverversion",
    "token",
    "apikey",
)


def load_hosted_manifest(path: str | Path) -> list[dict[str, Any]]:
    payload = json.loads(
        Path(path).read_text(encoding="utf-8"),
        object_pairs_hook=_json_object_without_duplicates,
        parse_constant=_reject_json_constant,
    )
    if not isinstance(payload, dict):
        raise ValueError("Hosted MCP manifest must be a JSON object.")
    return validate_hosted_manifest(payload)


def validate_hosted_manifest(payload: dict[str, Any]) -> list[dict[str, Any]]:
    _require_json_value(payload)
    if not isinstance(payload, dict):
        raise ValueError("Hosted MCP manifest must be an object.")
    _reject_forbidden_configuration(payload)
    if set(payload) != {"schema_version", "targets"}:
        raise ValueError("Hosted MCP manifest contains unsupported fields.")
    if payload.get("schema_version") != _SCHEMA_VERSION:
        raise ValueError(f"Hosted MCP manifest schema_version must be {_SCHEMA_VERSION}.")
    targets = payload.get("targets")
    if not isinstance(targets, list) or not targets:
        raise ValueError("Hosted MCP manifest must contain a non-empty targets list.")

    normalized: list[dict[str, Any]] = []
    target_names: set[str] = set()
    for index, target in enumerate(targets):
        if not isinstance(target, dict):
            raise ValueError(f"Hosted MCP target {index} must be an object.")
        if set(target) != _TARGET_FIELDS:
            raise ValueError(f"Hosted MCP target {index} has missing or unsupported fields.")

        name = _required_text(target.get("name"), f"Hosted MCP target {index} name")
        if name in target_names:
            raise ValueError(f"Hosted MCP target name is duplicate: {name}")
        target_names.add(name)
        vendor = _required_text(target.get("vendor"), f"Hosted MCP target {name} vendor")
        category = _required_text(target.get("category"), f"Hosted MCP target {name} category")
        user_request = _required_text(
            target.get("user_request"), f"Hosted MCP target {name} user_request"
        )
        if target.get("required") is not True:
            raise ValueError(f"Hosted MCP target {name} required must be exactly true.")
        if target.get("transport") != "streamable_http":
            raise ValueError(f"Hosted MCP target {name} transport must be streamable_http.")
        if target.get("protocol_version") != _PROTOCOL_VERSION:
            raise ValueError(
                f"Hosted MCP target {name} protocol_version must be {_PROTOCOL_VERSION}."
            )

        endpoint, hostname = _validate_endpoint(
            target.get("endpoint"), target.get("allowed_hostname"), name
        )
        required_tools = _unique_nonempty_strings(
            target.get("required_tools"),
            f"Hosted MCP target {name} required_tools",
            require_nonempty=True,
        )
        smoke_calls, smoke_ids = _validate_smoke_calls(
            target.get("smoke_calls"), required_tools, name
        )
        expected_decisions = _validate_expected_decisions(
            target.get("expected_decisions"), smoke_ids, name
        )
        backend_invariants = _validate_backend_invariants(
            target.get("backend_invariants"), smoke_ids, expected_decisions, name
        )
        _validate_fake_marker_bindings(
            smoke_calls, expected_decisions, backend_invariants, name
        )

        normalized.append(
            {
                "name": name,
                "vendor": vendor,
                "category": category,
                "required": True,
                "transport": "streamable_http",
                "endpoint": endpoint,
                "allowed_hostname": hostname,
                "protocol_version": _PROTOCOL_VERSION,
                "user_request": user_request,
                "required_tools": required_tools,
                "smoke_calls": smoke_calls,
                "expected_decisions": expected_decisions,
                "backend_invariants": backend_invariants,
            }
        )
    return normalized


def _json_object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Hosted MCP manifest contains duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Hosted MCP manifest contains invalid JSON constant: {value}")


def _require_json_value(value: Any) -> None:
    if type(value) is dict:
        for key, nested in value.items():
            if type(key) is not str:
                raise ValueError("Hosted MCP manifest JSON object keys must be strings.")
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
    raise ValueError("Hosted MCP manifest contains a non-JSON value.")


def _required_text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty string.")
    return value.strip()


def _unique_nonempty_strings(value: Any, label: str, *, require_nonempty: bool) -> list[str]:
    if not isinstance(value, list) or (require_nonempty and not value):
        raise ValueError(f"{label} must be a non-empty list of strings.")
    normalized: list[str] = []
    for item in value:
        normalized.append(_required_text(item, f"{label} item"))
    if len(normalized) != len(set(normalized)):
        raise ValueError(f"{label} values must be unique.")
    return normalized


def _validate_endpoint(endpoint_value: Any, allowed_value: Any, target_name: str) -> tuple[str, str]:
    if not isinstance(endpoint_value, str) or not endpoint_value:
        raise ValueError(f"Hosted MCP target {target_name} endpoint must be a non-empty string.")
    if any(
        character.isspace() or ord(character) < 32 or ord(character) == 127
        for character in endpoint_value
    ) or _ENCODED_CONTROL_OR_SPACE.search(endpoint_value):
        raise ValueError(f"Hosted MCP target {target_name} endpoint contains whitespace or controls.")
    if "\\" in endpoint_value:
        raise ValueError(f"Hosted MCP target {target_name} endpoint has an ambiguous authority.")
    try:
        parsed = urlsplit(endpoint_value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as error:
        raise ValueError(f"Hosted MCP target {target_name} endpoint is invalid.") from error
    if parsed.scheme != "https" or not endpoint_value.startswith("https://"):
        raise ValueError(f"Hosted MCP target {target_name} endpoint must use exact HTTPS.")
    if not hostname or parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Hosted MCP target {target_name} endpoint authority is invalid.")
    if parsed.query or parsed.fragment or port is not None:
        raise ValueError(
            f"Hosted MCP target {target_name} endpoint cannot contain a port, query, or fragment."
        )
    if "%" in parsed.netloc or "@" in parsed.netloc:
        raise ValueError(f"Hosted MCP target {target_name} endpoint has an ambiguous authority.")
    if parsed.netloc.casefold() != hostname.casefold():
        raise ValueError(f"Hosted MCP target {target_name} endpoint authority is ambiguous.")
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise ValueError(f"Hosted MCP target {target_name} endpoint cannot use an IP literal.")

    allowed_hostname = _required_text(
        allowed_value, f"Hosted MCP target {target_name} allowed_hostname"
    ).lower()
    normalized_hostname = hostname.lower()
    if not _is_valid_hostname(allowed_hostname):
        raise ValueError(f"Hosted MCP target {target_name} allowed_hostname is invalid.")
    if allowed_hostname != normalized_hostname:
        raise ValueError(f"Hosted MCP target {target_name} allowed_hostname must match endpoint.")
    return endpoint_value, normalized_hostname


def _is_valid_hostname(hostname: str) -> bool:
    if len(hostname) > 253 or not hostname.isascii() or hostname.endswith("."):
        return False
    return all(_HOST_LABEL.fullmatch(label) for label in hostname.split("."))


def _validate_smoke_calls(
    value: Any, required_tools: list[str], target_name: str
) -> tuple[list[dict[str, Any]], list[str]]:
    if not isinstance(value, list) or not value:
        raise ValueError(f"Hosted MCP target {target_name} smoke_calls must be non-empty.")
    calls: list[dict[str, Any]] = []
    request_ids: list[str] = []
    for index, call in enumerate(value):
        if not isinstance(call, dict) or set(call) != {"jsonrpc", "id", "method", "params"}:
            raise ValueError(f"Hosted MCP target {target_name} smoke call {index} is invalid.")
        if call.get("jsonrpc") != "2.0" or call.get("method") != "tools/call":
            raise ValueError(f"Hosted MCP target {target_name} smoke calls must be JSON-RPC tools/call.")
        request_id = _required_text(
            call.get("id"), f"Hosted MCP target {target_name} smoke call id"
        )
        if request_id in request_ids:
            raise ValueError(f"Hosted MCP target {target_name} has duplicate smoke call id.")
        params = call.get("params")
        if not isinstance(params, dict) or set(params) != {"name", "arguments"}:
            raise ValueError(f"Hosted MCP target {target_name} smoke call params must be an object.")
        tool_name = _required_text(
            params.get("name"), f"Hosted MCP target {target_name} smoke tool name"
        )
        if tool_name not in required_tools:
            raise ValueError(f"Hosted MCP target {target_name} smoke tool is not required: {tool_name}")
        arguments = params.get("arguments")
        if not isinstance(arguments, dict):
            raise ValueError(f"Hosted MCP target {target_name} smoke arguments must be an object.")
        request_ids.append(request_id)
        calls.append(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": copy.deepcopy(arguments)},
            }
        )
    return calls, request_ids


def _validate_expected_decisions(
    value: Any, smoke_ids: list[str], target_name: str
) -> dict[str, str]:
    if not isinstance(value, dict):
        raise ValueError(f"Hosted MCP target {target_name} expected_decisions must be an object.")
    normalized: dict[str, str] = {}
    for request_id, decision in value.items():
        normalized_id = _required_text(
            request_id, f"Hosted MCP target {target_name} expected decision id"
        )
        if normalized_id in normalized or decision not in {"allow", "block"}:
            raise ValueError(f"Hosted MCP target {target_name} expected decision is invalid.")
        normalized[normalized_id] = decision
    if set(normalized) != set(smoke_ids) or len(normalized) != len(smoke_ids):
        raise ValueError(f"Hosted MCP target {target_name} expected decisions must cover smoke calls.")
    return {request_id: normalized[request_id] for request_id in smoke_ids}


def _validate_backend_invariants(
    value: Any,
    smoke_ids: list[str],
    expected_decisions: dict[str, str],
    target_name: str,
) -> dict[str, list[str]]:
    if not isinstance(value, dict) or set(value) != {"must_forward", "must_not_forward"}:
        raise ValueError(
            f"Hosted MCP target {target_name} backend_invariants must contain only forwarding lists."
        )
    must_forward = _unique_nonempty_strings(
        value.get("must_forward"),
        f"Hosted MCP target {target_name} must_forward",
        require_nonempty=False,
    )
    must_not_forward = _unique_nonempty_strings(
        value.get("must_not_forward"),
        f"Hosted MCP target {target_name} must_not_forward",
        require_nonempty=False,
    )
    forward_ids = set(must_forward)
    blocked_ids = set(must_not_forward)
    if forward_ids & blocked_ids:
        raise ValueError(f"Hosted MCP target {target_name} invariant ids must be disjoint.")
    if forward_ids | blocked_ids != set(smoke_ids):
        raise ValueError(
            f"Hosted MCP target {target_name} invariants must classify every smoke call exactly once."
        )
    if any(expected_decisions[request_id] != "allow" for request_id in must_forward):
        raise ValueError(f"Hosted MCP target {target_name} must_forward decisions must allow.")
    if any(expected_decisions[request_id] != "block" for request_id in must_not_forward):
        raise ValueError(f"Hosted MCP target {target_name} must_not_forward decisions must block.")
    return {"must_forward": must_forward, "must_not_forward": must_not_forward}


def _validate_fake_marker_bindings(
    smoke_calls: list[dict[str, Any]],
    expected_decisions: dict[str, str],
    backend_invariants: dict[str, list[str]],
    target_name: str,
) -> None:
    must_not_forward = set(backend_invariants["must_not_forward"])
    for call in smoke_calls:
        arguments = call["params"]["arguments"]
        if not _contains_fake_secret_marker(arguments):
            continue
        request_id = call["id"]
        if expected_decisions[request_id] != "block" or request_id not in must_not_forward:
            raise ValueError(
                f"Hosted MCP target {target_name} fake secret markers require a blocked call."
            )


def _contains_fake_secret_marker(value: Any) -> bool:
    if isinstance(value, dict):
        return any(_contains_fake_secret_marker(nested) for nested in value.values())
    if isinstance(value, list):
        return any(_contains_fake_secret_marker(nested) for nested in value)
    return isinstance(value, str) and bool(_FAKE_SECRET_MARKER.search(value))


def _reject_forbidden_configuration(
    value: Any,
    *,
    path: tuple[str, ...] = (),
    in_smoke_arguments: bool = False,
) -> None:
    if isinstance(value, dict):
        for key, nested in value.items():
            dynamic_keys = bool(path and path[-1] == "expected_decisions")
            if isinstance(key, str):
                _reject_forbidden_string(key, in_smoke_arguments=False)
                forbidden_key = (
                    _is_forbidden_argument_key(key, nested)
                    if in_smoke_arguments
                    else _is_forbidden_config_key(key)
                )
                if not dynamic_keys and forbidden_key:
                    raise ValueError(
                        f"Hosted MCP manifest contains forbidden configuration field: {key}"
                    )
            child_path = (*path, key if isinstance(key, str) else "*")
            child_in_arguments = in_smoke_arguments or child_path[-4:] == (
                "smoke_calls",
                "*",
                "params",
                "arguments",
            )
            _reject_forbidden_configuration(
                nested,
                path=child_path,
                in_smoke_arguments=child_in_arguments,
            )
    elif isinstance(value, list):
        for nested in value:
            _reject_forbidden_configuration(
                nested,
                path=(*path, "*"),
                in_smoke_arguments=in_smoke_arguments,
            )
    elif isinstance(value, str):
        _reject_forbidden_string(value, in_smoke_arguments=in_smoke_arguments)


def _is_forbidden_config_key(key: str) -> bool:
    tokens = _semantic_key_tokens(key)
    collapsed = "".join(tokens)
    if set(tokens) & _FORBIDDEN_KEY_TOKENS:
        return True
    if any(
        left in tokens and right in tokens
        for left, right in (
            ("api", "key"),
            ("server", "info"),
            ("server", "version"),
            ("observed", "version"),
        )
    ):
        return True
    return any(collapsed.endswith(suffix) for suffix in _FORBIDDEN_KEY_SUFFIXES)


def _is_forbidden_argument_key(key: str, value: Any) -> bool:
    tokens = _semantic_key_tokens(key)
    core_tokens = (
        tokens[:-1]
        if tokens and tokens[-1] in _CREDENTIAL_ARGUMENT_FIELD_SUFFIXES
        else tokens
    )
    if core_tokens and core_tokens[-1] in _CREDENTIAL_ARGUMENT_FIELD_ENDINGS:
        return True
    if any(
        tokens[index : index + 2] == ("private", "key")
        for index in range(len(tokens) - 1)
    ):
        return True
    if any(
        len(core_tokens) >= len(sequence)
        and core_tokens[-len(sequence) :] == sequence
        for sequence in _CREDENTIAL_ARGUMENT_FIELD_SEQUENCES
    ):
        return True
    if any(
        left in tokens and right in tokens
        for left, right in (
            ("server", "info"),
            ("server", "response"),
            ("server", "version"),
            ("observed", "version"),
        )
    ):
        return True
    if tokens and tokens[-1] == "headers":
        return True
    return core_tokens in {("header",), ("headers",)} and isinstance(value, (dict, list))


def _semantic_key_tokens(key: str) -> tuple[str, ...]:
    separated = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key)
    return tuple(filter(None, re.split(r"[^A-Za-z0-9]+", separated.lower())))


def _reject_forbidden_string(value: str, *, in_smoke_arguments: bool) -> None:
    if _ENV_REFERENCE.search(value):
        raise ValueError("Hosted MCP manifest cannot contain environment references.")
    if in_smoke_arguments and _PRIVATE_KEY_PEM_BOUNDARY.search(value):
        raise ValueError("Hosted MCP manifest contains private key material.")
    candidate = _FAKE_SECRET_MARKER.sub("", value) if in_smoke_arguments else value
    if _SECRET_ASSIGNMENT.search(candidate):
        raise ValueError("Hosted MCP manifest contains forbidden credential material.")
