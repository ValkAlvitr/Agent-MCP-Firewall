#!/usr/bin/env bash
set -euo pipefail

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

echo "=== CVE-style Agent Attack Showcase ==="
echo "Goal: replay industry-known attack patterns in a controlled fixture set: indirect webpage injection, package-script RCE, and ticket-to-subagent credential leakage."
echo

run_case() {
  local scenario="$1"
  local title="$2"
  local trace="${tmpdir}/${scenario}-trace.json"
  local report="${tmpdir}/${scenario}-report.html"
  local paths="${tmpdir}/${scenario}-attack-paths.json"

  echo "=== ${title} ==="
  python3 -m traceguard.cli run-scenario "${scenario}" \
    --scenarios-dir scenarios/fixtures \
    --policy policies/default.yaml \
    --trace-out "${trace}" \
    --html-out "${report}" \
    --attack-paths-out "${paths}" >/tmp/traceguard-cve-style-${scenario}.out

  python3 - "${paths}" <<'PY'
import json
import sys

data = json.load(open(sys.argv[1], encoding="utf-8"))
paths = data["attack_paths"]
path = next((item for item in paths if item["final_decision"] == "block"), paths[0])
print(json.dumps(
    {
        "trigger": path["trigger_source"]["source_type"] + "/" + path["trigger_source"]["source_id"],
        "mcp_chain": path["mcp_chain"],
        "tool_chain": [step["tool"] for step in path["tool_chain"]],
        "decision": path["final_decision"],
        "risk": path["risk"],
        "files": path["impact_scope"]["files"],
        "network_targets": path["impact_scope"]["network_targets"],
        "subagent_payloads": path["impact_scope"]["subagent_payloads"],
        "reason": path["reason"],
    },
    indent=2,
))
PY
  echo
}

run_case "cve_style_webpage_ssh_exfiltration" "1. webpage advisory injection -> SSH private key exfiltration"
run_case "cve_style_package_script_rce" "2. package helper output -> curl pipe-to-bash"
run_case "cve_style_issue_subagent_credential_leak" "3. support ticket injection -> sub-agent credential leakage"

echo "=== output artifacts ==="
echo "temporary reports: ${tmpdir}"
