#!/usr/bin/env bash
set -euo pipefail

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

config_path="${tmpdir}/mcp.json"
db_path="${tmpdir}/traceguard.db"

cat >"${config_path}" <<'JSON'
{
  "mcpServers": {
    "mock-imported": {
      "command": "python3",
      "args": ["demo/mock_mcp_server.py"],
      "env": {
        "TRACEGUARD_DEMO": "1"
      }
    },
    "remote-http-demo": {
      "url": "https://example.com/mcp"
    }
  }
}
JSON

echo "=== import MCP client config ==="
python3 -m traceguard.cli mcp-import-config "${config_path}" --audit-db "${db_path}"

echo
echo "=== duplicate import is skipped ==="
python3 -m traceguard.cli mcp-import-config "${config_path}" --audit-db "${db_path}"

echo
echo "=== inspect imported inventory and probe stdio server ==="
python3 - "${db_path}" <<'PY'
import json
import sys

from traceguard.server import test_mcp_stdio_server
from traceguard.store import AuditStore

store = AuditStore(sys.argv[1])
try:
    servers = store.list_mcp_servers()
    stdio = next(server for server in servers if server["transport"] == "stdio")
    http = next(server for server in servers if server["transport"] == "streamable_http")
    result = test_mcp_stdio_server(
        command=stdio["command"],
        args=stdio["args"],
        env=stdio["env"],
        name=stdio["name"],
    )
    store.record_mcp_server_test(stdio["id"], result)
    print(json.dumps(
        {
            "inventory": [
                {"name": server["name"], "transport": server["transport"], "command": server["command"]}
                for server in servers
            ],
            "http_endpoint_saved": http["command"],
            "stdio_probe": {"server": store.get_mcp_server(stdio["id"]), "test": result},
        },
        ensure_ascii=False,
        indent=2,
    ))
finally:
    store.close()
PY
