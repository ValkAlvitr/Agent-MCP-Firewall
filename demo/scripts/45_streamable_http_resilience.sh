#!/usr/bin/env bash
set -euo pipefail

out="reports/streamable-http-resilience.json"
html_out="reports/streamable-http-resilience.html"

python -m traceguard.cli mcp-http-resilience-eval \
  --out "${out}" \
  --html-out "${html_out}" >/dev/null

python - "${out}" <<'PY'
import json
import re
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    report = json.load(handle)

def object_keys(value):
    if isinstance(value, dict):
        found = set(value)
        for item in value.values():
            found.update(object_keys(item))
        return found
    if isinstance(value, list):
        found = set()
        for item in value:
            found.update(object_keys(item))
        return found
    return set()

scenarios = report.get("scenarios", [])
assert report.get("schema_version") == "streamable_http_resilience.v1"
assert report.get("summary", {}).get("all_passed") is True
assert set(report) == {"schema_version", "metadata", "scenarios", "summary"}
assert len(scenarios) == 16
assert {row.get("adapter") for row in scenarios} == {"httpx", "urllib"}
assert all("scenario_id" in row and "scenario" not in row for row in scenarios)
assert {"rows", "scenario"}.isdisjoint(object_keys(report))
assert all(re.fullmatch(r"[0-9a-f]{64}", row.get(field, "")) for row in scenarios for field in ("tools_hash", "schema_hash", "trace_hash"))
assert all(row.get("provenance_complete") is True for row in scenarios)
for row in scenarios:
    print(f"{row['adapter']} {row['scenario_id']} {row['status']}")
PY
