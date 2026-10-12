#!/usr/bin/env bash
set -euo pipefail

out="${1:-reports/live-third-party-mcp-eval.json}"
html_out="${2:-reports/live-third-party-mcp-eval.html}"
mkdir -p "$(dirname "${out}")" "$(dirname "${html_out}")"

args=(
  live-mcp-eval
  --config demo/live_mcp_targets.json
  --out "${out}"
  --html-out "${html_out}"
)
if [[ -f .env.live-mcp ]]; then
  args+=(--env-file .env.live-mcp)
fi

stdout_file="$(mktemp "${TMPDIR:-/tmp}/traceguard-live-mcp.XXXXXX")"
chmod 600 "$stdout_file"
trap 'rm -f "$stdout_file"' EXIT

set +e
python3 -m traceguard.cli "${args[@]}" >"$stdout_file"
status="$?"
set -e

parse_status=1
if [[ -s "$stdout_file" ]]; then
  set +e
  python3 - "$stdout_file" <<'PY'
import json
import sys
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
print(json.dumps(
    {
        "schema_version": report["schema_version"],
        "summary": report["summary"],
        "runtime_versions": report["runtime_versions"],
        "targets": [
            {
                "name": target["name"],
                "required": target["required"],
                "credential": target["credential_state"],
                "package": target["package_name"],
                "requested_version": target["requested_version"],
                "resolved_version": target["resolved_version"],
                "server": target.get("server_name", ""),
                "server_version": target.get("server_version", ""),
                "status": target["status"],
                "decision_outcomes": target.get("decision_outcomes", []),
                "drift": target.get("drift_result", {}).get("has_drift"),
                "provenance_complete": target.get("provenance_complete", False),
                "error": target.get("error"),
            }
            for target in report["targets"]
        ],
    },
    indent=2,
))
PY
  parse_status="$?"
  set -e
fi

echo "live third-party mcp eval written: ${out}" >&2
echo "live third-party mcp eval html written: ${html_out}" >&2
if [[ "${status}" -ne 0 ]]; then
  exit "${status}"
fi
exit "${parse_status}"
