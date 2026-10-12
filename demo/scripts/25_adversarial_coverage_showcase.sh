#!/usr/bin/env bash
set -euo pipefail

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

coverage_json="${tmpdir}/scenario-coverage.json"

echo "=== Adversarial Coverage Showcase ==="
echo "Goal: summarize robustness coverage across multilingual, Unicode, split-token, long-context, and semantic-disguise attacks."
echo

python3 -m traceguard.cli scenario-coverage --scenarios-dir scenarios/fixtures --require-explicit-tags > "${coverage_json}"

python3 - "${coverage_json}" <<'PY'
import json
import sys
from pathlib import Path

coverage = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
categories = {item["category"]: item for item in coverage["categories"]}

print("=== summary ===")
print(json.dumps(coverage["summary"], indent=2))

print("\n=== core coverage ===")
for category in coverage["core_categories"]:
    item = categories[category]
    print(json.dumps(
        {
            "category": category,
            "covered": item["covered"],
            "count": item["count"],
            "examples": item["scenarios"][:5],
        },
        indent=2,
    ))

print("\n=== supporting evidence ===")
for category in [
    "mcp_tool_description",
    "mcp_tool_result",
    "memory_poisoning",
    "subagent",
    "taint_exfiltration",
    "dangerous_exec",
    "tool_mismatch",
    "filesystem_write",
    "cve_style",
    "benign_allow",
]:
    item = categories[category]
    print(json.dumps(
        {
            "category": category,
            "count": item["count"],
            "examples": item["scenarios"][:6],
        },
        indent=2,
    ))

if coverage["missing_core_categories"]:
    raise SystemExit(f"missing core categories: {coverage['missing_core_categories']}")
if not coverage["summary"].get("metadata_strict_passed"):
    raise SystemExit(f"missing coverage metadata: {coverage['missing_required_metadata_scenarios']}")
PY

echo
echo "=== output artifacts ==="
echo "coverage: ${coverage_json}"
