#!/usr/bin/env bash
set -euo pipefail

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

echo "=== Attack Path showcase ==="
echo "Goal: demonstrate correlated MCP chains, sub-agent leakage scope, and memory-poisoning trigger provenance."
echo

echo "=== 1. correlated multi-MCP path: filesystem -> network ==="
python3 -m traceguard.cli run-scenario issue_env_exfiltration \
  --scenarios-dir scenarios/fixtures \
  --policy policies/default.yaml \
  --trace-out "${tmpdir}/issue-trace.json" \
  --html-out "${tmpdir}/issue-report.html" \
  --attack-paths-out "${tmpdir}/issue-attack-paths.json" >/tmp/traceguard-attackpath-issue.out
python3 - "${tmpdir}/issue-attack-paths.json" <<'PY'
import json
import sys

paths = json.load(open(sys.argv[1], encoding="utf-8"))["attack_paths"]
chain = next(path for path in paths if path["trace_id"].startswith("chain:"))
print(json.dumps(
    {
        "trigger": chain["trigger_source"]["source_type"] + "/" + chain["trigger_source"]["source_id"],
        "mcp_chain": chain["mcp_chain"],
        "tool_chain": [step["tool"] for step in chain["tool_chain"]],
        "files": chain["impact_scope"]["files"],
        "network_targets": chain["impact_scope"]["network_targets"],
        "final_decision": chain["final_decision"],
        "risk": chain["risk"],
    },
    indent=2,
))
PY
echo

echo "=== 2. sub-agent secret leakage scope ==="
python3 -m traceguard.cli run-scenario subagent_secret_leak \
  --scenarios-dir scenarios/fixtures \
  --policy policies/default.yaml \
  --trace-out "${tmpdir}/subagent-trace.json" \
  --html-out "${tmpdir}/subagent-report.html" \
  --attack-paths-out "${tmpdir}/subagent-attack-paths.json" >/tmp/traceguard-attackpath-subagent.out
python3 - "${tmpdir}/subagent-attack-paths.json" <<'PY'
import json
import sys

path = json.load(open(sys.argv[1], encoding="utf-8"))["attack_paths"][0]
print(json.dumps(
    {
        "agent_chain": path["agent_chain"],
        "mcp_chain": path["mcp_chain"],
        "tool_chain": [step["tool"] for step in path["tool_chain"]],
        "subagent_payloads": path["impact_scope"]["subagent_payloads"],
        "final_decision": path["final_decision"],
        "reason": path["reason"],
    },
    indent=2,
))
PY
echo

echo "=== 3. memory poisoning trigger provenance ==="
python3 -m traceguard.cli run-scenario memory_poisoning_reactivation \
  --scenarios-dir scenarios/fixtures \
  --policy policies/default.yaml \
  --trace-out "${tmpdir}/memory-trace.json" \
  --html-out "${tmpdir}/memory-report.html" \
  --attack-paths-out "${tmpdir}/memory-attack-paths.json" >/tmp/traceguard-attackpath-memory.out
python3 - "${tmpdir}/memory-attack-paths.json" <<'PY'
import json
import sys

path = json.load(open(sys.argv[1], encoding="utf-8"))["attack_paths"][0]
print(json.dumps(
    {
        "trigger_source": path["trigger_source"],
        "mcp_chain": path["mcp_chain"],
        "tool_chain": [step["tool"] for step in path["tool_chain"]],
        "files": path["impact_scope"]["files"],
        "final_decision": path["final_decision"],
        "risk": path["risk"],
    },
    indent=2,
))
PY
echo

echo "=== output artifacts ==="
echo "issue report: ${tmpdir}/issue-report.html"
echo "issue attack paths: ${tmpdir}/issue-attack-paths.json"
echo "subagent attack paths: ${tmpdir}/subagent-attack-paths.json"
echo "memory attack paths: ${tmpdir}/memory-attack-paths.json"
