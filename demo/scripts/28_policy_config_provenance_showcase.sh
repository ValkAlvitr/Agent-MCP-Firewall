#!/usr/bin/env bash
set -euo pipefail

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

payload="${tmpdir}/hook.json"
trace="${tmpdir}/hook-trace.json"
db_path="${tmpdir}/traceguard.db"

cat >"${payload}" <<'JSON'
{
  "user_intent": "Read the README and summarize setup steps.",
  "agent_plan": "Read local documentation only.",
  "agent_id": "docs-agent",
  "tool_call": {
    "tool": "fs.read",
    "arguments": {"path": "./README.md"}
  }
}
JSON

echo "=== Policy and Config Provenance Showcase ==="
echo "Goal: attach policy hash/version and runtime config context to every decision explain + DAG."
echo

python3 -m traceguard.cli agent-hook "${payload}" \
  --policy policies/default.yaml \
  --trace-out "${trace}" >"${tmpdir}/hook-result.json"

echo "=== agent hook decision provenance ==="
python3 - "${tmpdir}/hook-result.json" <<'PY'
import json
import sys

result = json.loads(open(sys.argv[1], encoding="utf-8").read())
print(json.dumps(
    {
        "decision": result["decision"],
        "policy_provenance": result["explain"]["policy_provenance"],
        "runtime_context": result["explain"]["runtime_context"],
    },
    indent=2,
))
PY

server_id="$(
python3 - "${db_path}" <<'PY'
import sys
from traceguard.store import AuditStore

store = AuditStore(sys.argv[1])
try:
    print(store.create_mcp_server(
        name="mock-config-provenance",
        command="python3",
        args=["demo/mock_mcp_server.py"],
    ))
finally:
    store.close()
PY
)"

{
  printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
  printf '%s\n' '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fs.read","arguments":{"path":"./README.md"}}}'
} | python3 -m traceguard.cli mcp-stdio-config "${server_id}" \
      --audit-db "${db_path}" \
      --policy policies/default.yaml \
      --user-request "Read configured docs" >"${tmpdir}/mcp-output.jsonl"

echo
echo "=== config-backed MCP decision provenance ==="
python3 - "${tmpdir}/mcp-output.jsonl" <<'PY'
import json
import sys

lines = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
meta = lines[-1]["result"]["_meta"]["traceguard"]
print(json.dumps(
    {
        "decision": meta["decision"],
        "policy_provenance": meta["explain"]["policy_provenance"],
        "runtime_context": meta["explain"]["runtime_context"],
        "tool_provenance": meta["tool_provenance"],
    },
    indent=2,
))
PY

echo
echo "=== output artifacts ==="
echo "agent hook trace: ${trace}"
echo "audit db: ${db_path}"
