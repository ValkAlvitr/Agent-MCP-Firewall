#!/usr/bin/env bash
set -euo pipefail

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

config_path="${tmpdir}/.cursor/mcp.json"
db_path="${tmpdir}/traceguard.db"
mkdir -p "$(dirname "${config_path}")"

cat >"${config_path}" <<'JSON'
{
  "mcpServers": {
    "mock-installed": {
      "command": "python3",
      "args": ["demo/mock_mcp_server.py"]
    }
  }
}
JSON

echo "=== discover client configs ==="
python3 -m traceguard.cli mcp-discover-configs --home "${tmpdir}" --include-missing

echo
echo "=== install protected config with backup ==="
install_json="$(python3 -m traceguard.cli mcp-install-config "${config_path}" \
  --audit-db "${db_path}" \
  --user-request "Read project documents")"
echo "${install_json}"
backup_path="$(python3 - "${install_json}" <<'PY'
import json
import sys

print(json.loads(sys.argv[1])["backup_path"])
PY
)"

echo
echo "=== installed protected config ==="
cat "${config_path}"

echo
echo "=== smoke installed config ==="
python3 - "${config_path}" <<'PY'
import json
import subprocess
import sys

config = json.loads(open(sys.argv[1], encoding="utf-8").read())
entry = config["mcpServers"]["mock-installed"]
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

echo
echo "=== restore original backup ==="
python3 -m traceguard.cli mcp-restore-config "${config_path}" --backup "${backup_path}"

echo
echo "=== restored config ==="
cat "${config_path}"
