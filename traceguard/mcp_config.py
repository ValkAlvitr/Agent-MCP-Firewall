from __future__ import annotations

import json
import shlex
import shutil
from pathlib import Path
from time import strftime
from typing import Any
from urllib.parse import urlparse


CLIENT_CONFIG_CANDIDATES = [
    {
        "client": "claude-desktop",
        "platform": "macos",
        "path": "Library/Application Support/Claude/claude_desktop_config.json",
    },
    {
        "client": "claude-desktop",
        "platform": "linux",
        "path": ".config/Claude/claude_desktop_config.json",
    },
    {
        "client": "cursor",
        "platform": "all",
        "path": ".cursor/mcp.json",
    },
    {
        "client": "cursor",
        "platform": "linux",
        "path": ".config/Cursor/User/mcp.json",
    },
]


def load_mcp_config_file(path: str | Path) -> dict[str, Any]:
    config_path = Path(path).expanduser()
    if not config_path.exists():
        raise FileNotFoundError(f"MCP config file not found: {config_path}")
    if not config_path.is_file():
        raise ValueError(f"MCP config path is not a file: {config_path}")
    return parse_mcp_config_text(config_path.read_text(encoding="utf-8"), source=str(config_path))


def parse_mcp_config_text(text: str, *, source: str = "mcp-config") -> dict[str, Any]:
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid MCP config JSON in {source}: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError("MCP config JSON must be an object.")
    return document


def parse_mcp_config_document(document: dict[str, Any], *, source: str = "mcp-config") -> dict[str, Any]:
    entries = list(_iter_server_entries(document))
    if not entries:
        raise ValueError("MCP config must contain mcpServers, servers, or a direct command entry.")

    warnings: list[str] = []
    servers: list[dict[str, Any]] = []
    for name, value in entries:
        try:
            server = _normalize_server_config(name, value)
        except ValueError as exc:
            warnings.append(f"Skipped {name}: {exc}")
            continue
        servers.append(server)

    return {
        "source": source,
        "total_entries": len(entries),
        "servers": servers,
        "warnings": warnings,
    }


def import_mcp_server_configs(store: Any, configs: list[dict[str, Any]]) -> dict[str, Any]:
    imported: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    resolved: list[dict[str, Any]] = []
    existing = {
        _signature(server): server
        for server in store.list_mcp_servers()
    }
    for config in configs:
        signature = _signature(config)
        if signature in existing:
            resolved.append(existing[signature])
            skipped.append(
                {
                    "reason": "duplicate",
                    "name": config["name"],
                    "existing_id": existing[signature]["id"],
                    "command": config["command"],
                    "args": list(config["args"]),
                }
            )
            continue
        server_id = store.create_mcp_server(**config)
        server = store.get_mcp_server(server_id)
        if server is not None:
            imported.append(server)
            resolved.append(server)
            existing[signature] = server
    return {
        "imported_count": len(imported),
        "skipped_count": len(skipped),
        "imported": imported,
        "skipped": skipped,
        "resolved": resolved,
    }


def build_protected_mcp_config(
    servers: list[dict[str, Any]],
    *,
    audit_db: str | Path,
    policy: str = "policies/default.yaml",
    user_request: str = "Proxy session",
    python_command: str = "python",
) -> dict[str, Any]:
    mcp_servers: dict[str, dict[str, Any]] = {}
    used_names: set[str] = set()
    for server in servers:
        key = _unique_config_key(str(server.get("name") or "mcp-server"), used_names)
        used_names.add(key)
        if server.get("transport") == "streamable_http":
            mcp_servers[key] = {
                "command": python_command,
                "args": [
                    "-m",
                    "traceguard.cli",
                    "mcp-http",
                    str(server["command"]),
                    "--policy",
                    policy,
                    "--user-request",
                    user_request,
                    "--mcp-server",
                    str(server.get("name") or "http-backend"),
                ],
            }
        else:
            mcp_servers[key] = {
                "command": python_command,
                "args": [
                    "-m",
                    "traceguard.cli",
                    "mcp-stdio-config",
                    str(server["id"]),
                    "--audit-db",
                    str(audit_db),
                    "--policy",
                    policy,
                    "--user-request",
                    user_request,
                ],
            }
    return {"mcpServers": mcp_servers}


def protect_mcp_config_document(
    store: Any,
    document: dict[str, Any],
    *,
    source: str = "mcp-config",
    audit_db: str | Path,
    policy: str = "policies/default.yaml",
    user_request: str = "Proxy session",
    python_command: str = "python",
) -> dict[str, Any]:
    parsed = parse_mcp_config_document(document, source=source)
    imported = import_mcp_server_configs(store, parsed["servers"])
    protected_config = build_protected_mcp_config(
        imported["resolved"],
        audit_db=audit_db,
        policy=policy,
        user_request=user_request,
        python_command=python_command,
    )
    return {
        **parsed,
        **imported,
        "protected_config": protected_config,
    }


def discover_mcp_client_configs(
    *,
    home: str | Path | None = None,
    include_missing: bool = False,
) -> list[dict[str, Any]]:
    root = Path(home).expanduser() if home is not None else Path.home()
    results: list[dict[str, Any]] = []
    for candidate in CLIENT_CONFIG_CANDIDATES:
        path = root / str(candidate["path"])
        exists = path.is_file()
        if not exists and not include_missing:
            continue
        results.append(
            {
                "client": candidate["client"],
                "platform": candidate["platform"],
                "path": str(path),
                "exists": exists,
            }
        )
    return results


def install_protected_mcp_config(
    store: Any,
    *,
    source_path: str | Path,
    target_path: str | Path | None = None,
    audit_db: str | Path,
    policy: str = "policies/default.yaml",
    user_request: str = "Proxy session",
    python_command: str = "python",
    backup: bool = True,
    dry_run: bool = False,
) -> dict[str, Any]:
    source = Path(source_path).expanduser()
    target = Path(target_path).expanduser() if target_path is not None else source
    document = load_mcp_config_file(source)
    result = protect_mcp_config_document(
        store,
        document,
        source=str(source),
        audit_db=audit_db,
        policy=policy,
        user_request=user_request,
        python_command=python_command,
    )
    backup_path = _backup_path(target) if backup and target.exists() else None
    protected_text = json.dumps(result["protected_config"], ensure_ascii=False, indent=2) + "\n"
    if not dry_run:
        target.parent.mkdir(parents=True, exist_ok=True)
        if backup_path is not None:
            shutil.copy2(target, backup_path)
        target.write_text(protected_text, encoding="utf-8")
    return {
        "source_path": str(source),
        "target_path": str(target),
        "backup_path": str(backup_path) if backup_path is not None else "",
        "dry_run": dry_run,
        "protected_config": result["protected_config"],
        "servers": result["resolved"],
        "warnings": result["warnings"],
        "imported_count": result["imported_count"],
        "skipped_count": result["skipped_count"],
        "total_entries": result["total_entries"],
    }


def restore_mcp_config_backup(
    target_path: str | Path,
    *,
    backup_path: str | Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    target = Path(target_path).expanduser()
    backup = Path(backup_path).expanduser() if backup_path is not None else latest_backup_path(target)
    if backup is None:
        raise FileNotFoundError(f"No TraceGuard backup found for {target}")
    if not backup.is_file():
        raise FileNotFoundError(f"MCP config backup not found: {backup}")
    if not dry_run:
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(backup, target)
    return {
        "target_path": str(target),
        "backup_path": str(backup),
        "dry_run": dry_run,
    }


def latest_backup_path(target_path: str | Path) -> Path | None:
    target = Path(target_path).expanduser()
    pattern = f"{target.name}.traceguard-backup-*"
    candidates = sorted(target.parent.glob(pattern), key=lambda path: path.name, reverse=True)
    return candidates[0] if candidates else None


def _iter_server_entries(document: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    if "mcpServers" in document:
        return _entries_from_collection(document["mcpServers"])
    if "servers" in document:
        return _entries_from_collection(document["servers"])
    if "command" in document or "command_line" in document:
        return [(str(document.get("name") or "mcp-server"), document)]
    return []


def _entries_from_collection(collection: Any) -> list[tuple[str, dict[str, Any]]]:
    entries: list[tuple[str, dict[str, Any]]] = []
    if isinstance(collection, dict):
        for name, value in collection.items():
            if isinstance(value, dict):
                entries.append((str(name), value))
            else:
                entries.append((str(name), {"_invalid": value}))
    elif isinstance(collection, list):
        for index, value in enumerate(collection, start=1):
            if isinstance(value, dict):
                entries.append((str(value.get("name") or f"server-{index}"), value))
            else:
                entries.append((f"server-{index}", {"_invalid": value}))
    return entries


def _normalize_server_config(name: str, value: dict[str, Any]) -> dict[str, Any] | None:
    if "_invalid" in value:
        raise ValueError("server entry must be a JSON object.")

    transport = str(value.get("transport") or value.get("type") or "").strip().lower()
    if not transport:
        transport = "url" if value.get("url") and not (value.get("command") or value.get("command_line")) else "stdio"
    if transport in {"http", "streamable-http"}:
        transport = "streamable_http"
    if transport in {"url", "sse"}:
        transport = "streamable_http"
    if transport == "streamable_http":
        endpoint = str(value.get("url") or value.get("endpoint") or value.get("command") or "").strip()
        parsed = urlparse(endpoint)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("streamable_http endpoint must be an http(s) URL.")
        enabled_value = value.get("enabled", True)
        disabled_value = value.get("disabled", False)
        enabled = _as_bool(enabled_value) and not _as_bool(disabled_value)
        return {
            "name": str(value.get("name") or name or parsed.netloc).strip(),
            "transport": "streamable_http",
            "command": endpoint,
            "args": [],
            "env": {},
            "enabled": enabled,
        }
    if transport not in {"stdio", "local"}:
        raise ValueError(f"transport {transport or 'unknown'} is not supported.")

    command_line = str(value.get("command_line") or "").strip()
    if command_line:
        parts = shlex.split(command_line)
        if not parts:
            raise ValueError("command_line is empty.")
        command = parts[0]
        args = parts[1:]
    else:
        command = str(value.get("command") or "").strip()
        if not command:
            raise ValueError("missing command.")
        args = _normalize_args(value.get("args", []))

    env = _normalize_env(value.get("env", {}))
    enabled_value = value.get("enabled", True)
    disabled_value = value.get("disabled", False)
    enabled = _as_bool(enabled_value) and not _as_bool(disabled_value)

    return {
        "name": str(value.get("name") or name or command).strip(),
        "transport": "stdio",
        "command": command,
        "args": args,
        "env": env,
        "enabled": enabled,
    }


def _normalize_args(value: Any) -> list[str]:
    if value in (None, ""):
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    if isinstance(value, str):
        return shlex.split(value)
    raise ValueError("args must be a list or shell-style string.")


def _normalize_env(value: Any) -> dict[str, str]:
    if value in (None, ""):
        return {}
    if isinstance(value, dict):
        return {str(key): str(item) for key, item in value.items()}
    if isinstance(value, str):
        parsed = parse_mcp_config_text(value, source="env")
        return {str(key): str(item) for key, item in parsed.items()}
    raise ValueError("env must be a JSON object.")


def _as_bool(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() not in {"", "0", "false", "no", "off"}
    return bool(value)


def _signature(server: dict[str, Any]) -> tuple[str, str, tuple[str, ...]]:
    return (
        str(server.get("name") or ""),
        str(server.get("command") or ""),
        tuple(str(item) for item in server.get("args", [])),
    )


def _unique_config_key(name: str, used: set[str]) -> str:
    base = name.strip() or "mcp-server"
    if base not in used:
        return base
    index = 2
    while f"{base}-{index}" in used:
        index += 1
    return f"{base}-{index}"


def _backup_path(target: Path) -> Path:
    return target.with_name(f"{target.name}.traceguard-backup-{strftime('%Y%m%d%H%M%S')}")
