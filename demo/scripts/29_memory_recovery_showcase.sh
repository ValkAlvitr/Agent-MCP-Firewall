#!/usr/bin/env bash
set -euo pipefail

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT
out="${1:-reports/memory-recovery.json}"
mkdir -p "$(dirname "${out}")"

echo "=== Memory Recovery Showcase ==="
echo "Goal: surface poisoned memory/RAG recovery actions, audit trail, status workflow, and provenance edges."
echo

python3 -m traceguard.cli run-all \
  --scenarios-dir scenarios/fixtures \
  --policy policies/default.yaml \
  --trace-out "${tmpdir}/trace-all.json" \
  --html-out "${tmpdir}/memory-report.html" \
  --metrics-out "${tmpdir}/metrics.json" \
  --attack-paths-out "${tmpdir}/memory-attack-paths.json" >/tmp/traceguard-memory-recovery.out

python3 -m traceguard.cli memory-recovery-report \
  --trace "${tmpdir}/trace-all.json" \
  --out "${out}" >/tmp/traceguard-memory-recovery-report.out

python3 - "${out}" "${tmpdir}/memory-attack-paths.json" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1], encoding="utf-8"))
paths = json.load(open(sys.argv[2], encoding="utf-8"))["attack_paths"]
path = next(item for item in paths if item.get("recovery", {}).get("poisoned_memory"))
print(json.dumps(
    {
        "schema_version": report["schema_version"],
        "case_count": report["case_count"],
        "source_count": report["source_count"],
        "status_counts": report["status_counts"],
        "provenance": report["provenance"],
        "sample_attack_path_recovery": path["recovery"],
    },
    indent=2,
))
PY

echo
echo "=== output artifacts ==="
echo "memory report: ${tmpdir}/memory-report.html"
echo "memory attack paths: ${tmpdir}/memory-attack-paths.json"
echo "memory recovery artifact: ${out}"
