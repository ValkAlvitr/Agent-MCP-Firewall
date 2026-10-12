#!/usr/bin/env bash
set -euo pipefail

report_json="${1:-reports/alignment-batch-compare.json}"
mkdir -p "$(dirname "${report_json}")"

echo "=== Alignment Batch Baseline Comparison ==="
echo "Goal: compare the active semantic alignment provider against the local semantic-frame baseline."
echo

python3 -m traceguard.cli alignment-batch-check \
  --scenarios-dir scenarios/fixtures \
  --provider "${TRACEGUARD_ALIGNMENT_BATCH_PROVIDER:-default}" \
  --compare-default \
  --out "${report_json}"

echo
echo "alignment comparison report: ${report_json}" >&2
