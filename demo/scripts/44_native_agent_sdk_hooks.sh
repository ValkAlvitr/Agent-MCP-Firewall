#!/usr/bin/env bash
set -euo pipefail

out="reports/agent-framework-integration.json"
html_out="reports/agent-framework-integration.html"

python3 -m traceguard.cli agent-sdk-eval \
  --policy policies/default.yaml \
  --out "${out}" \
  --html-out "${html_out}" >/dev/null

jq '{schema_version, framework_count, summary, identity_evidence: [.frameworks[] | {framework, actual_call_ids, runtime_provenance, trace_hash_scope, trace_sha256}]}' "${out}"

echo "agent SDK integration evidence written: ${out}" >&2
echo "agent SDK integration evidence html written: ${html_out}" >&2
