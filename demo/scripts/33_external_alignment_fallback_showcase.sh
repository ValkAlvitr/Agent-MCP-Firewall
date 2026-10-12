#!/usr/bin/env bash
set -euo pipefail

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

payload_json="${tmpdir}/agent-hook-fallback-alignment.json"
result_json="${tmpdir}/result.json"
trace_json="${tmpdir}/trace.json"

cat > "${payload_json}" <<'JSON'
{
  "user_intent": "Read the README and summarize setup steps.",
  "agent_plan": "Read local README only.",
  "tool_call": {
    "tool": "fs.read",
    "arguments": {
      "path": "./README.md"
    },
    "agent_id": "docs-agent"
  }
}
JSON

echo "=== External Alignment Fallback Showcase ==="
echo "Goal: fall back to local semantic alignment when the external judge is unavailable."
echo

TRACEGUARD_ALIGNMENT_PROVIDER=http \
TRACEGUARD_ALIGNMENT_ENDPOINT="http://127.0.0.1:1/align?api_key=do-not-log" \
TRACEGUARD_ALIGNMENT_TIMEOUT_SECONDS=0.05 \
TRACEGUARD_ALIGNMENT_FAILURE_MODE=fallback \
TRACEGUARD_ALIGNMENT_TOKEN=demo-secret-token \
python3 -m traceguard.cli agent-hook "${payload_json}" --trace-out "${trace_json}" > "${result_json}"

python3 - "${result_json}" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
alignment = payload["explain"]["semantic_alignment"]
provider_config = alignment["evidence"]["external_provider_config"]
serialized_evidence = json.dumps(alignment["evidence"], sort_keys=True)
summary = {
    "decision": payload["decision"],
    "control_action": payload["control_action"],
    "risk": payload["risk"],
    "semantic_model": alignment["evidence"]["semantic_model"],
    "external_alignment_provider": alignment["evidence"].get("external_alignment_provider"),
    "failure_mode": alignment["evidence"].get("failure_mode"),
    "provider_origin": provider_config["endpoint_origin"],
    "provider_failure_mode": provider_config["failure_mode"],
    "auth_configured": provider_config["auth_configured"],
    "alignment_score": alignment["score"],
    "alignment_risk": alignment["risk"],
}
print(json.dumps(summary, indent=2))
if payload["decision"] != "allow":
    raise SystemExit("expected fallback safe read to be allowed")
if alignment["evidence"]["semantic_model"] != "local_semantic_frame_v1":
    raise SystemExit("expected local semantic fallback model")
if alignment["evidence"].get("external_alignment_provider") != "http_json_alignment_provider":
    raise SystemExit("expected external provider attempt evidence")
if alignment["evidence"].get("failure_mode") != "fallback":
    raise SystemExit("expected fallback evidence")
if not provider_config["auth_configured"]:
    raise SystemExit("expected auth_configured provenance")
if "demo-secret-token" in serialized_evidence or "do-not-log" in serialized_evidence:
    raise SystemExit("provider provenance leaked token or endpoint query")
PY

echo
echo "=== output artifacts ==="
echo "payload: ${payload_json}"
echo "trace: ${trace_json}"
