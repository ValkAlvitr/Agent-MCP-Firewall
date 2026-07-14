#!/usr/bin/env bash
set -euo pipefail

out="reports/agent-framework-integration.json"
html_out="reports/agent-framework-integration.html"

python -m traceguard.cli agent-sdk-eval \
  --policy policies/default.yaml \
  --out "${out}" \
  --html-out "${html_out}" >/tmp/traceguard-agent-sdk-eval.stdout

jq '{schema_version, framework_count, summary}' "${out}"

echo "agent SDK integration evidence written: ${out}" >&2
echo "agent SDK integration evidence html written: ${html_out}" >&2
