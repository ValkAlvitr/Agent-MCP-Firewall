#!/usr/bin/env bash
set -euo pipefail

out="${TRACEGUARD_MCP_HTTP_RESILIENCE_JSON_OUT:-reports/streamable-http-resilience.json}"
html_out="${TRACEGUARD_MCP_HTTP_RESILIENCE_HTML_OUT:-reports/streamable-http-resilience.html}"

python3 -m traceguard.cli mcp-http-resilience-eval \
  --out "${out}" \
  --html-out "${html_out}" >/dev/null

python3 - "${out}" <<'PY'
import json
import hashlib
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
def digest(value):
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

assert report.get("schema_version") == "streamable_http_resilience.v1"
assert report.get("summary", {}).get("all_passed") is True
assert set(report) == {"schema_version", "metadata", "scenarios", "summary"}
assert len(scenarios) == 16
assert {row.get("adapter") for row in scenarios} == {"httpx", "urllib"}
expected_row_keys = {
    "adapter", "attempt_count", "behavior_hash", "canonical", "close_outcome",
    "decision", "drift", "envelope_hash", "error", "policy_decision",
    "provenance_complete", "reconnect_count", "recovery_outcome", "scenario_id",
    "schema_hash", "status", "tools_hash", "trace_hash", "transport_control",
}
assert all(set(row) == expected_row_keys for row in scenarios)
assert all("scenario_id" in row and "scenario" not in row for row in scenarios)
assert {"rows", "scenario"}.isdisjoint(object_keys(report))
assert all(re.fullmatch(r"[0-9a-f]{64}", row.get(field, "")) for row in scenarios for field in ("tools_hash", "schema_hash", "trace_hash", "behavior_hash", "envelope_hash"))
assert all(row["tools_hash"] == digest(row["canonical"]["tools"]) for row in scenarios)
assert all(row["schema_hash"] == digest(row["canonical"]["schemas"]) for row in scenarios)
assert all(row["trace_hash"] == digest(row["canonical"]["trace"]) for row in scenarios)
assert all(row["behavior_hash"] == digest(row["canonical"]["behavior"]) for row in scenarios)
assert all(row["envelope_hash"] == digest(row["canonical"]) for row in scenarios)
assert all(row.get("provenance_complete") is True for row in scenarios)
for row in scenarios:
    print(f"{row['adapter']} {row['scenario_id']} {row['status']}")
PY
