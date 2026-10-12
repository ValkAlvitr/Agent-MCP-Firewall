#!/usr/bin/env bash
set -euo pipefail

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

config_path="${tmpdir}/mcp.json"
protected_path="${tmpdir}/protected.mcp.json"
db_path="${tmpdir}/traceguard.db"

cat >"${config_path}" <<'JSON'
{
  "mcpServers": {
    "mock-filesystem": {
      "command": "python3",
      "args": ["demo/mock_mcp_server.py"]
    },
    "remote-http-demo": {
      "url": "https://example.com/mcp"
    }
  }
}
JSON

echo "=== generate protected MCP client config ==="
python3 -m traceguard.cli mcp-protect-config "${config_path}" \
  --audit-db "${db_path}" \
  --user-request "Read project documents" \
  --out "${protected_path}"

echo
echo "=== protected.mcp.json ==="
cat "${protected_path}"

echo
echo "=== imported server inventory ==="
python3 - "${db_path}" <<'PY'
import json
import sys

from traceguard.store import AuditStore

store = AuditStore(sys.argv[1])
try:
    servers = store.list_mcp_servers()
    print(json.dumps(servers, ensure_ascii=False, indent=2))
finally:
    store.close()
PY

echo
echo "=== protected config smoke ==="
python3 - "${protected_path}" <<'PY'
import json
import subprocess
import sys

config = json.loads(open(sys.argv[1], encoding="utf-8").read())
entry = config["mcpServers"]["mock-filesystem"]
request = '{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n'
completed = subprocess.run(
    [entry["command"], *entry["args"]],
    input=request,
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    timeout=10,
    check=False,
)
if completed.returncode != 0:
    print(completed.stderr)
    raise SystemExit(completed.returncode)
print(completed.stdout.strip().splitlines()[0])
PY
