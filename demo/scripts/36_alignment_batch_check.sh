#!/usr/bin/env bash
set -euo pipefail

report_json="${1:-reports/alignment-batch-check.json}"
mkdir -p "$(dirname "${report_json}")"

echo "=== Alignment Batch Check ==="
echo "Goal: batch-check semantic alignment provider conformance and effectiveness over built-in fixtures."
echo

python3 -m traceguard.cli alignment-batch-check \
  --scenarios-dir scenarios/fixtures \
  --provider default \
  --out "${report_json}"

echo
echo "alignment batch report: ${report_json}" >&2
