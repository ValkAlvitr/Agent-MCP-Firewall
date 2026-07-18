#!/usr/bin/env bash
set -euo pipefail

out="${1:-reports/github-hosted-mcp-smoke.json}"
html_out="${2:-reports/github-hosted-mcp-smoke.html}"
env_file="${TRACEGUARD_HOSTED_MCP_ENV_FILE:-.env.hosted-mcp}"
mkdir -p "$(dirname "${out}")" "$(dirname "${html_out}")"

set +e
python - "${env_file}" "${out}" "${html_out}" <<'PY'
import json
import os
import subprocess
import sys
from pathlib import Path
from traceguard.evidence_publication import publish_text_pair_atomic
from traceguard.authenticated_hosted_mcp import load_authenticated_credentials, load_authenticated_env_values

env_path, json_path, html_path = map(Path, sys.argv[1:])
token = None
configuration_error = False
missing_token = False
path_present = os.path.lexists(env_path)
if path_present:
    try:
        values = load_authenticated_env_values(env_path)
        missing_token = not values.get("GITHUB_MCP_BEARER_TOKEN")
        if not missing_token:
            token = load_authenticated_credentials(env_path, ["GITHUB_MCP_BEARER_TOKEN"]).token_provider()
    except Exception:
        configuration_error = True
report = {
    "schema_version": "github_hosted_mcp_smoke.v1",
    "status": "skipped" if (not path_present or missing_token) else "failed",
    "credential_state": "present" if token else ("invalid" if configuration_error else "missing"),
    "auth_profile": "bearer",
    "reason": "credential_missing" if (not path_present or missing_token) else ("auth_configuration_failed" if configuration_error else "live_smoke_not_configured"),
}
if token:
    result = subprocess.run(
        [sys.executable, "-m", "traceguard.cli", "authenticated-hosted-mcp-eval",
         "--config", "demo/authenticated_hosted_mcp_targets.json", "--env-file", str(env_path),
         "--out", str(json_path), "--html-out", str(html_path)],
        check=False,
    )
    sys.exit(result.returncode)
document = json.dumps(report, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
html = "<!doctype html><html><body><pre>" + json.dumps(report, sort_keys=True) + "</pre></body></html>"
publish_text_pair_atomic((json_path, document), (html_path, html))
print(json.dumps({"status": report["status"]}, separators=(",", ":")))
sys.exit(0 if report["status"] == "skipped" else 2)
PY
status="$?"
set -e
exit "${status}"
