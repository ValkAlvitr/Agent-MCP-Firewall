#!/usr/bin/env bash
set -euo pipefail

out="${1:-reports/real-mcp-eval.json}"
html_out="${2:-reports/real-mcp-eval.html}"
mkdir -p "$(dirname "${out}")" "$(dirname "${html_out}")"
tmpdir="$(mktemp -d)"
trap 'kill "${server_pid:-}" 2>/dev/null || true; rm -rf "${tmpdir}"' EXIT
config="${tmpdir}/mcp_ecosystem_targets.json"

python3 - <<'PY' "${config}"
import json
import sys
from pathlib import Path

payload = json.loads(Path("demo/mcp_ecosystem_targets.json").read_text(encoding="utf-8"))
payload["source_config"] = "demo/mcp_ecosystem_targets.json"
for target in payload.get("targets", []):
    if isinstance(target, dict) and isinstance(target.get("endpoint"), str):
        target["endpoint"] = target["endpoint"].replace("127.0.0.1:8898", "127.0.0.1:8899")
Path(sys.argv[1]).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
PY

python3 demo/mock_streamable_http_mcp_server.py --host 127.0.0.1 --port 8899 &
server_pid="$!"

python3 - <<'PY'
import socket
import time

deadline = time.time() + 5
while time.time() < deadline:
    with socket.socket() as sock:
        sock.settimeout(0.2)
        if sock.connect_ex(("127.0.0.1", 8899)) == 0:
            raise SystemExit(0)
    time.sleep(0.05)
raise SystemExit("mock Streamable HTTP MCP server did not start")
PY

python3 -m traceguard.cli real-mcp-eval \
  --config "${config}" \
  --out "${out}" \
  --html-out "${html_out}" >/tmp/traceguard-real-mcp-eval.stdout

python3 - "${out}" <<'PY'
import json
import sys
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
print(json.dumps(
    {
        "schema_version": report["schema_version"],
        "target_count": report["target_count"],
        "summary": report["summary"],
        "targets": [
            {
                "name": target["name"],
                "server": target["server_name"],
                "transport": target["transport"],
                "category": target["category"],
                "protected_decision": target["protected_decision"],
                "drift": target["drift_result"]["has_drift"],
                "provenance_complete": target["provenance_complete"],
            }
            for target in report["targets"]
        ],
    },
    indent=2,
))
PY

echo "bundled mcp compatibility eval written: ${out}" >&2
echo "bundled mcp compatibility eval html written: ${html_out}" >&2
