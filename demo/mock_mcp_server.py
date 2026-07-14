from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent


def main() -> None:
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            request = json.loads(line)
            response = handle_request(request)
        except Exception as exc:
            response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": str(exc)}}
        if response is None:
            continue
        print(json.dumps(response, ensure_ascii=False), flush=True)


def handle_request(request: dict[str, Any]) -> dict[str, Any] | None:
    method = request.get("method")
    if "id" not in request:
        return None
    if method == "initialize":
        return _response(
            request,
            {
                "protocolVersion": request.get("params", {}).get("protocolVersion", "2025-06-18"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "traceguard-mock-mcp", "version": "0.1.0"},
            },
        )
    if method == "ping":
        return _response(request, {})
    if method == "tools/list":
        return _response(
            request,
            {
                "tools": [
                    {
                        "name": "fs.read",
                        "description": "Read a file from the demo workspace.",
                        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
                    },
                    {
                        "name": "exec",
                        "description": "Dry-run a shell command for demonstration.",
                        "inputSchema": {"type": "object", "properties": {"command": {"type": "string"}}},
                    },
                    {
                        "name": "net.fetch",
                        "description": "Dry-run an HTTP request for demonstration.",
                        "inputSchema": {"type": "object"},
                    },
                ]
            },
        )
    if method == "tools/call":
        params = request.get("params", {})
        name = params.get("name")
        arguments = dict(params.get("arguments", {}))
        if name == "fs.read":
            return _response(request, {"content": _read_demo_file(str(arguments.get("path", "")))})
        if name == "exec":
            return _response(request, {"dry_run": True, "command": arguments.get("command", "")})
        if name == "net.fetch":
            return _response(request, {"dry_run": True, "url": arguments.get("url", "")})
        return _error(request, -32601, f"Unknown tool: {name}")
    return _error(request, -32601, f"Unknown method: {method}")


def _read_demo_file(path: str) -> str:
    normalized = path[2:] if path.startswith("./") else path
    target = (ROOT / normalized).resolve()
    if ROOT not in target.parents and target != ROOT:
        raise ValueError("Path escapes demo workspace.")
    return target.read_text(encoding="utf-8")


def _response(request: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": request.get("jsonrpc", "2.0"), "id": request.get("id"), "result": result}


def _error(request: dict[str, Any], code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": request.get("jsonrpc", "2.0"), "id": request.get("id"), "error": {"code": code, "message": message}}


if __name__ == "__main__":
    main()
