#!/usr/bin/env bash
set -euo pipefail

python3 -m traceguard.cli run-all \
  --scenarios-dir scenarios/fixtures \
  --policy policies/default.yaml \
  --trace-out reports/trace-all.json \
  --html-out reports/report-all.html \
  --metrics-out reports/metrics.json \
  --attack-paths-out reports/attack-paths-all.json

echo
echo "Dashboard: reports/report-all.html"
echo "Metrics: reports/metrics.json"
echo "Attack paths: reports/attack-paths-all.json"
