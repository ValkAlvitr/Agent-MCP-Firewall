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

rows = report.get("rows", [])
assert report.get("schema_version") == "streamable_http_resilience.v1"
assert report.get("summary", {}).get("all_passed") is True
assert len(rows) == 16
assert {row.get("adapter") for row in rows} == {"httpx", "urllib"}
assert all(re.fullmatch(r"[0-9a-f]{64}", row.get(field, "")) for row in rows for field in ("tools_hash", "schema_hash", "trace_hash"))
assert all(row.get("provenance_complete") is True for row in rows)
for row in rows:
    print(f"{row['adapter']} {row['scenario']} {row['status']}")
PY
