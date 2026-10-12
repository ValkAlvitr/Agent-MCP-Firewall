#!/usr/bin/env bash
set -euo pipefail

out="${1:-reports/hosted-streamable-http-mcp-eval.json}"
html_out="${2:-reports/hosted-streamable-http-mcp-eval.html}"
reports_dir="$(dirname "${out}")"
mkdir -p "${reports_dir}" "$(dirname "${html_out}")"

temp_dir="$(mktemp -d "${reports_dir}/.hosted-mcp-eval.XXXXXX")"
chmod 700 "${temp_dir}"
trap 'rm -rf "${temp_dir}"' EXIT
temp_json="${temp_dir}/report.json"
temp_html="${temp_dir}/report.html"

set +e
python3 -m traceguard.cli hosted-mcp-eval \
  --config demo/hosted_mcp_targets.json \
  --out "${temp_json}" \
  --html-out "${temp_html}" \
  >"${temp_dir}/cli.stdout" \
  2>"${temp_dir}/cli.stderr"
status="$?"
set -e

publication_status=3
if [[ -f "${temp_json}" && -f "${temp_html}" ]]; then
  set +e
  python3 - "${temp_json}" "${temp_html}" "${out}" "${html_out}" \
    2>"${temp_dir}/publication.stderr" <<'PY'
import json
import sys
from pathlib import Path

from traceguard.evidence_publication import publish_text_pair_atomic

json_source, html_source, json_target, html_target = map(Path, sys.argv[1:])
publish_text_pair_atomic(
    (json_target, json_source.read_text(encoding="utf-8")),
    (html_target, html_source.read_text(encoding="utf-8")),
)
report = json.loads(json_source.read_text(encoding="utf-8"))
print(json.dumps({"schema_version": report["schema_version"], "summary": report["summary"]}, separators=(",", ":")))
PY
  publication_status="$?"
  set -e
fi

if [[ "${status}" -ne 0 ]]; then
  exit "${status}"
fi
exit "${publication_status}"
