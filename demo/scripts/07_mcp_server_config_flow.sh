#!/usr/bin/env bash
set -euo pipefail

python3 - <<'PY'
import json
from pathlib import Path

from traceguard.server import test_mcp_stdio_server
from traceguard.store import AuditStore

db_path = Path("data/mcp-server-config-demo.db")
db_path.parent.mkdir(parents=True, exist_ok=True)
if db_path.exists():
    db_path.unlink()

store = AuditStore(db_path)
try:
    server_id = store.create_mcp_server(
        name="mock-demo",
        command="python3",
        args=["demo/mock_mcp_server.py"],
    )
    print("=== configured MCP server ===")
    print(json.dumps(store.get_mcp_server(server_id), ensure_ascii=False, indent=2))

    result = test_mcp_stdio_server(
        command="python3",
        args=["demo/mock_mcp_server.py"],
        name="mock-demo",
    )
    store.record_mcp_server_test(server_id, result)
    print("\n=== stdio probe result ===")
    print(json.dumps(result, ensure_ascii=False, indent=2))

    print("\n=== persisted server status ===")
    print(json.dumps(store.get_mcp_server(server_id), ensure_ascii=False, indent=2))

    store.delete_mcp_server(server_id)
    print("\n=== remaining MCP servers ===")
    print(json.dumps(store.list_mcp_servers(), ensure_ascii=False, indent=2))
finally:
    store.close()
PY
