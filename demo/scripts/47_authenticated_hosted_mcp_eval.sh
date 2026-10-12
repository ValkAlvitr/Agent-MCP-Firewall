#!/usr/bin/env bash
set -euo pipefail

out="${1:-reports/authenticated-hosted-mcp-eval.json}"
html_out="${2:-reports/authenticated-hosted-mcp-eval.html}"
reports_dir="$(dirname "${out}")"
mkdir -p "${reports_dir}" "$(dirname "${html_out}")"
temp_dir="$(mktemp -d "${reports_dir}/.authenticated-hosted-mcp-eval.XXXXXX")"
chmod 700 "${temp_dir}"
trap 'rm -rf "${temp_dir}"' EXIT
# --local-fixture starts demo.mock_authenticated_http_mcp_server in the CLI.

set +e
python3 -m traceguard.cli authenticated-hosted-mcp-eval \
  --config demo/authenticated_hosted_mcp_targets.json \
  --local-fixture \
  --out "${temp_dir}/report.json" \
  --html-out "${temp_dir}/report.html" \
  >"${temp_dir}/cli.stdout" 2>"${temp_dir}/cli.stderr"
status="$?"
set -e

if [[ -f "${temp_dir}/report.json" && -f "${temp_dir}/report.html" ]]; then
  python3 - "${temp_dir}/report.json" "${temp_dir}/report.html" "${out}" "${html_out}" <<'PY'
from pathlib import Path
import sys
from traceguard.evidence_publication import publish_text_pair_atomic

json_source, html_source, json_target, html_target = map(Path, sys.argv[1:])
publish_text_pair_atomic(
    (json_target, json_source.read_text(encoding="utf-8")),
    (html_target, html_source.read_text(encoding="utf-8")),
)
PY
fi
exit "${status}"
