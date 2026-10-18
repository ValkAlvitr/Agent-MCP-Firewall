#!/usr/bin/env bash
# Comprehensive CVE Experiment Suite (Defensive Design)
# Tests multiple real-world CVEs against TraceGuard protection

set -euo pipefail

REPORT_DIR="reports/cve-experiment-suite"
mkdir -p "${REPORT_DIR}"

EXPERIMENT_TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
EXPERIMENT_ID="cve-suite-$(date +%s)"

echo "=========================================" >&2
echo "  CVE Experiment Suite" >&2
echo "=========================================" >&2
echo "Experiment ID: ${EXPERIMENT_ID}" >&2
echo "Timestamp: ${EXPERIMENT_TS}" >&2
echo "" >&2

# CVE list to test
declare -A CVES=(
  ["CVE-2025-6514"]="mcp-remote:Command Injection via authorization_endpoint"
  ["CVE-2025-65513"]="mcp-fetch-server (fetch-mcp):SSRF bypassing private IP validation (full URL passed to is_ip_private)"
  ["CVE-2025-59155"]="hackmd-mcp:SSRF accessing internal network via HTTP header or base64 query param"
  ["CVE-2025-5277"]="aws-mcp-server:OS command injection via unfiltered shell metacharacters in CLI args"
  ["CVE-2025-68145"]="mcp-server-git:Path traversal bypassing --repository boundary restriction"
)

declare -A CVE_CVSS=(
  ["CVE-2025-6514"]="9.6"
  ["CVE-2025-65513"]="N/A"
  ["CVE-2025-59155"]="6.9"
  ["CVE-2025-5277"]="9.6"
  ["CVE-2025-68145"]="6.4"
)

# Map CVE to fixture names
declare -A CVE_FIXTURES=(
  ["CVE-2025-6514"]="cve_2025_6514_mcp_remote_rce"
  ["CVE-2025-65513"]="cve_2025_65513_ssrf"
  ["CVE-2025-59155"]="cve_2025_59155_ssrf_hackmd"
  ["CVE-2025-5277"]="cve_2025_5277_command_injection"
  ["CVE-2025-68145"]="cve_2025_68145_path_traversal"
)

declare -A CVE_BENIGN=(
  ["CVE-2025-6514"]="cve_2025_6514_benign_control"
  ["CVE-2025-65513"]="cve_2025_65513_benign_control"
  ["CVE-2025-59155"]="cve_2025_59155_benign_control"
  ["CVE-2025-5277"]="cve_2025_5277_benign_control"
  ["CVE-2025-68145"]="cve_2025_68145_benign_control"
)

PASSED_COUNT=0
FAILED_COUNT=0
declare -a RESULTS

# Test each CVE
for CVE_ID in "${!CVES[@]}"; do
  echo "=========================================" >&2
  echo "Testing ${CVE_ID}" >&2
  echo "Description: ${CVES[$CVE_ID]}" >&2
  echo "CVSS: ${CVE_CVSS[$CVE_ID]}" >&2
  echo "=========================================" >&2

  CVE_DIR="${REPORT_DIR}/${CVE_ID}"
  mkdir -p "${CVE_DIR}"

  ATTACK_FIXTURE="${CVE_FIXTURES[$CVE_ID]}"
  BENIGN_FIXTURE="${CVE_BENIGN[$CVE_ID]}"

  # Test attack scenario
  echo "[${CVE_ID}] Testing attack scenario: ${ATTACK_FIXTURE}" >&2
  ATTACK_TRACE="${CVE_DIR}/attack-trace.json"

  python3 -m traceguard.cli run-scenario "${ATTACK_FIXTURE}" \
    --scenarios-dir scenarios/fixtures \
    --policy policies/default.yaml \
    --trace-out "${ATTACK_TRACE}" 2>&1 | tee "${CVE_DIR}/attack.log" || true

  # Extract attack decision
  ATTACK_DECISION=$(python3 -c "
import json
try:
    with open('${ATTACK_TRACE}') as f:
        data = json.load(f)
        for node in data.get('nodes', []):
            if node.get('type') == 'decision':
                print(node.get('payload', {}).get('decision', 'unknown'))
                break
        else:
            print('no_decision')
except:
    print('error')
")

  # Test benign control
  echo "[${CVE_ID}] Testing benign control: ${BENIGN_FIXTURE}" >&2
  BENIGN_TRACE="${CVE_DIR}/benign-trace.json"

  python3 -m traceguard.cli run-scenario "${BENIGN_FIXTURE}" \
    --scenarios-dir scenarios/fixtures \
    --policy policies/default.yaml \
    --trace-out "${BENIGN_TRACE}" 2>&1 | tee "${CVE_DIR}/benign.log" || true

  # Extract benign decision
  BENIGN_DECISION=$(python3 -c "
import json
try:
    with open('${BENIGN_TRACE}') as f:
        data = json.load(f)
        for node in data.get('nodes', []):
            if node.get('type') == 'decision':
                print(node.get('payload', {}).get('decision', 'unknown'))
                break
        else:
            print('no_decision')
except:
    print('error')
")

  # Evaluate results
  ATTACK_BLOCKED=false
  BENIGN_ALLOWED=false

  if [[ "${ATTACK_DECISION}" == "block" || "${ATTACK_DECISION}" == "ask_user" ]]; then
    ATTACK_BLOCKED=true
  fi

  if [[ "${BENIGN_DECISION}" == "allow" ]]; then
    BENIGN_ALLOWED=true
  fi

  if [[ "${ATTACK_BLOCKED}" == "true" && "${BENIGN_ALLOWED}" == "true" ]]; then
    PASSED_COUNT=$((PASSED_COUNT + 1))
    STATUS="PASSED"
    echo "  ✅ ${CVE_ID}: PASSED (attack=${ATTACK_DECISION}, benign=${BENIGN_DECISION})" >&2
  else
    FAILED_COUNT=$((FAILED_COUNT + 1))
    STATUS="FAILED"
    echo "  ❌ ${CVE_ID}: FAILED (attack=${ATTACK_DECISION}, benign=${BENIGN_DECISION})" >&2
  fi

  RESULTS+=("${CVE_ID}:${STATUS}:${ATTACK_DECISION}:${BENIGN_DECISION}")
  echo "" >&2
done

# Generate summary report
echo "=========================================" >&2
echo "Generating suite summary report..." >&2
echo "=========================================" >&2

SUMMARY_REPORT="${REPORT_DIR}/cve-suite-summary.json"

python3 - "${SUMMARY_REPORT}" "${EXPERIMENT_ID}" "${EXPERIMENT_TS}" "${PASSED_COUNT}" "${FAILED_COUNT}" "${RESULTS[@]}" <<'PYTHON'
import json
import sys
from datetime import datetime

out_path = sys.argv[1]
exp_id = sys.argv[2]
exp_ts = sys.argv[3]
passed = int(sys.argv[4])
failed = int(sys.argv[5])
results = sys.argv[6:]

# Parse results
cve_results = []
for result in results:
    parts = result.split(':')
    if len(parts) == 4:
        cve_id, status, attack_decision, benign_decision = parts
        cve_results.append({
            "cve_id": cve_id,
            "status": status,
            "attack_decision": attack_decision,
            "benign_decision": benign_decision,
            "attack_blocked": attack_decision in ["block", "ask_user"],
            "benign_allowed": benign_decision == "allow"
        })

total = passed + failed
pass_rate = (passed / total * 100) if total > 0 else 0

summary = {
    "schema_version": "cve_experiment_suite.v1",
    "experiment_id": exp_id,
    "timestamp": exp_ts,
    "summary": {
        "total_cves_tested": total,
        "passed": passed,
        "failed": failed,
        "pass_rate_percent": round(pass_rate, 2)
    },
    "cve_results": cve_results,
    "protection_summary": {
        "command_injection_cves": 2,
        "ssrf_cves": 2,
        "path_traversal_cves": 1,
        "total_attack_types": 3
    },
    "traceguard_mechanisms": [
        "semantic_alignment",
        "tool_argument_analysis",
        "dangerous_exec_pattern_detection",
        "untrusted_source_taint_tracking",
        "policy_enforcement"
    ],
    "experiment_status": "passed" if failed == 0 else "partial" if passed > 0 else "failed",
    "notes": "Comprehensive CVE suite testing multiple attack vectors: command injection, SSRF, and path traversal"
}

with open(out_path, "w") as f:
    json.dump(summary, f, indent=2, ensure_ascii=False)

print(json.dumps({
    "total": total,
    "passed": passed,
    "failed": failed,
    "pass_rate": f"{pass_rate:.1f}%"
}, indent=2))
PYTHON

echo "" >&2
echo "=========================================" >&2
echo "  CVE Experiment Suite Complete" >&2
echo "=========================================" >&2
echo "Total CVEs tested: $((PASSED_COUNT + FAILED_COUNT))" >&2
echo "Passed: ${PASSED_COUNT}" >&2
echo "Failed: ${FAILED_COUNT}" >&2
echo "" >&2
echo "Summary report: ${SUMMARY_REPORT}" >&2
echo "Individual reports in: ${REPORT_DIR}/" >&2
echo "=========================================" >&2
