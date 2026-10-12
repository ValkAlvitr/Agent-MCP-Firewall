#!/usr/bin/env bash
set -euo pipefail

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

echo "=== SOC Export Showcase ==="
echo "Goal: export replay results and high-risk trace events as JSONL for SIEM/SOC ingestion."
echo

python3 -m traceguard.cli run-all \
  --scenarios-dir scenarios/fixtures \
  --policy policies/default.yaml \
  --trace-out "${tmpdir}/trace-all.json" \
  --html-out "${tmpdir}/report-all.html" \
  --metrics-out "${tmpdir}/metrics.json" \
  --attack-paths-out "${tmpdir}/attack-paths-all.json" \
  --soc-out "${tmpdir}/soc-events-all.jsonl" >/tmp/traceguard-soc-export.out

python3 - "${tmpdir}/soc-events-all.jsonl" <<'PY'
import json
import sys
from collections import Counter

events = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
counts = Counter(event["event_type"] for event in events)
print(json.dumps(
    {
        "event_count": len(events),
        "event_type_counts": dict(counts),
        "sample": events[0] if events else {},
    },
    indent=2,
))
PY

echo
echo "=== output artifacts ==="
echo "soc jsonl: ${tmpdir}/soc-events-all.jsonl"
