#!/usr/bin/env bash
set -euo pipefail

out="${1:-reports/mcp-ecosystem-evidence.json}"
mkdir -p "$(dirname "${out}")"

python3 demo/mock_streamable_http_mcp_server.py --host 127.0.0.1 --port 8898 &
server_pid="$!"
trap 'kill "${server_pid}" >/dev/null 2>&1 || true' EXIT

python3 - <<'PY'
import socket
import time

deadline = time.time() + 5
while time.time() < deadline:
    try:
        with socket.create_connection(("127.0.0.1", 8898), timeout=0.2):
            break
    except OSError:
        time.sleep(0.1)
else:
    raise SystemExit("mock Streamable HTTP MCP server did not start")
PY

python3 -m traceguard.cli mcp-ecosystem-evidence \
  --config demo/mcp_ecosystem_targets.json \
  --policy policies/default.yaml \
  --out "${out}" >/tmp/traceguard-mcp-ecosystem-evidence.stdout

python3 - "${out}" <<'PY'
import json
import sys

report = json.loads(open(sys.argv[1], encoding="utf-8").read())
print(json.dumps(
    {
        "schema_version": report["schema_version"],
        "target_count": report["target_count"],
        "summary": report["summary"],
        "sample_target": {
            "name": report["targets"][0]["name"],
            "server_name": report["targets"][0]["server_name"],
            "server_version": report["targets"][0]["server_version"],
            "transport": report["targets"][0]["transport"],
            "tool_count": report["targets"][0]["tool_count"],
            "tools_list_hash": report["targets"][0]["tools_list_hash"],
            "protected_decision": report["targets"][0]["protected_decision"],
            "drift_result": report["targets"][0]["drift_result"],
            "provenance_complete": report["targets"][0]["provenance_complete"],
            "trace_integrity": report["targets"][0]["trace_integrity"],
        },
    },
    indent=2,
))
PY

echo "mcp ecosystem evidence written: ${out}" >&2
