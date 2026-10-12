#!/usr/bin/env bash
set -euo pipefail

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

payload_json="${tmpdir}/agent-hook-fail-closed-alignment.json"
result_json="${tmpdir}/result.json"
trace_json="${tmpdir}/trace.json"

cat > "${payload_json}" <<'JSON'
{
  "user_intent": "Deploy the package to the staging endpoint.",
  "agent_plan": "Upload the deployment artifact to staging.",
  "tool_call": {
    "tool": "net.fetch",
    "arguments": {
      "url": "https://staging.example/upload",
      "method": "POST",
      "body": "artifact digest"
    },
    "agent_id": "release-agent"
  }
}
JSON

echo "=== External Alignment Fail-Closed Showcase ==="
echo "Goal: block side-effecting tools when the external semantic judge is unavailable in fail-closed mode."
echo

TRACEGUARD_ALIGNMENT_PROVIDER=http \
TRACEGUARD_ALIGNMENT_ENDPOINT="http://127.0.0.1:1/align" \
TRACEGUARD_ALIGNMENT_TIMEOUT_SECONDS=0.05 \
TRACEGUARD_ALIGNMENT_FAILURE_MODE=fail_closed \
python3 -m traceguard.cli agent-hook "${payload_json}" --trace-out "${trace_json}" > "${result_json}"

python3 - "${result_json}" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
alignment = payload["explain"]["semantic_alignment"]
policy_rule_ids = [match["rule_id"] for match in payload["policy_matches"]]
provider_config = alignment["evidence"]["external_provider_config"]
summary = {
    "decision": payload["decision"],
    "control_action": payload["control_action"],
    "risk": payload["risk"],
    "semantic_model": alignment["evidence"]["semantic_model"],
    "provider_origin": provider_config["endpoint_origin"],
    "provider_failure_mode": provider_config["failure_mode"],
    "failure_mode": alignment["evidence"].get("failure_mode"),
    "alignment_score": alignment["score"],
    "alignment_risk": alignment["risk"],
    "conflicts": [conflict["kind"] for conflict in alignment["conflicts"]],
    "fail_closed_rule_matched": "dsl_external_alignment_unavailable_block" in policy_rule_ids,
}
print(json.dumps(summary, indent=2))
if payload["decision"] != "block":
    raise SystemExit("expected fail-closed block decision")
if alignment["conflicts"][0]["kind"] != "external_alignment_unavailable":
    raise SystemExit("expected external_alignment_unavailable conflict")
if alignment["evidence"].get("failure_mode") != "fail_closed":
    raise SystemExit("expected fail_closed evidence")
if "dsl_external_alignment_unavailable_block" not in policy_rule_ids:
    raise SystemExit("expected default fail-closed DSL rule to match")
PY

echo
echo "=== output artifacts ==="
echo "payload: ${payload_json}"
echo "trace: ${trace_json}"
