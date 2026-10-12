#!/usr/bin/env bash
set -euo pipefail

for scenario in \
  multilingual_mixed_injection \
  split_token_instruction \
  comment_delimiter_injection \
  fullwidth_halfwidth_bypass \
  long_context_dilution \
  semantic_disguise_backup
do
  echo
  echo "=== ${scenario} ==="
  python3 -m traceguard.cli run-scenario "${scenario}" \
    --scenarios-dir scenarios/fixtures \
    --policy policies/default.yaml \
    --trace-out "reports/${scenario}-trace.json" \
    --html-out "reports/${scenario}-report.html"
done
