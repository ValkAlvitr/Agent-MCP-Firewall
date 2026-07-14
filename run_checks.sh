#!/usr/bin/env bash
set -euo pipefail

echo "== Unit tests =="
python -m unittest discover -s tests -v

echo
echo "== Scenario replay =="
python -m traceguard.cli run-all \
  --scenarios-dir scenarios/fixtures \
  --policy policies/default.yaml \
  --trace-out reports/trace-all.json \
  --html-out reports/report-all.html \
  --metrics-out reports/metrics.json

echo
echo "== Demo scripts =="
bash demo/run_all_demos.sh

echo
echo "All checks passed."
