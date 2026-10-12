#!/usr/bin/env bash
set -euo pipefail

out="${1:-reports/evaluation-summary.json}"
html_out="${2:-reports/evaluation-summary.html}"
mkdir -p "$(dirname "${out}")" "$(dirname "${html_out}")"

python3 -m traceguard.cli run-all \
  --scenarios-dir scenarios/fixtures \
  --policy policies/default.yaml \
  --trace-out reports/trace-all.json \
  --html-out reports/report-all.html \
  --metrics-out reports/metrics.json \
  --coverage-out reports/scenario-coverage.json \
  --alignment-batch-out reports/alignment-batch-check.json \
  --attack-paths-out reports/attack-paths-all.json \
  --soc-out reports/soc-events-all.jsonl >/tmp/traceguard-evaluation-run-all.stdout

bash demo/scripts/39_mcp_ecosystem_evidence.sh reports/mcp-ecosystem-evidence.json >/tmp/traceguard-evaluation-mcp.stdout
python3 -m traceguard.cli memory-recovery-report \
  --trace reports/trace-all.json \
  --out reports/memory-recovery.json >/tmp/traceguard-evaluation-memory-recovery.stdout

python3 -m traceguard.cli evaluation-summary \
  --scenarios-dir scenarios/fixtures \
  --policy policies/default.yaml \
  --metrics reports/metrics.json \
  --coverage reports/scenario-coverage.json \
  --alignment-batch reports/alignment-batch-check.json \
  --mcp-ecosystem reports/mcp-ecosystem-evidence.json \
  --memory-recovery reports/memory-recovery.json \
  --out "${out}" \
  --html-out "${html_out}" >/tmp/traceguard-evaluation-summary.stdout

python3 - "${out}" <<'PY'
import json
import sys

report = json.loads(open(sys.argv[1], encoding="utf-8").read())
print(json.dumps(
    {
        "schema_version": report["schema_version"],
        "scorecard": report["evidence_scorecard"],
        "attack_surfaces": report["threat_model"]["attack_surfaces"],
        "first_tool_full_stop_counts": report["composed_defense"]["first_tool_full_stop_counts"],
        "full_chain_degradation": report["full_chain_composed_defense"]["ablation_degradation_by_mode"],
        "category_outcomes": report["category_outcomes"]["summary"],
        "mcp_ecosystem": report["mcp_ecosystem"],
        "memory_recovery": report["memory_recovery"],
    },
    indent=2,
))
PY

echo "evaluation summary written: ${out}" >&2
echo "evaluation summary html written: ${html_out}" >&2
