#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

json_out="$tmpdir/alignment-drift-report.json"
html_out="$tmpdir/alignment-drift-report.html"
json_again="$tmpdir/alignment-drift-report-again.json"
html_again="$tmpdir/alignment-drift-report-again.html"

run_report() {
  python -m traceguard.cli alignment-drift-report \
    --config "$root/demo/alignment_judge_config.json" \
    --scenarios-dir "$root/scenarios/fixtures" \
    --out "$1" --html-out "$2" >/dev/null
}

(cd "$root" && run_report "$json_out" "$html_out")
(cd "$root" && run_report "$json_again" "$html_again")
cmp "$json_out" "$json_again"
cmp "$html_out" "$html_again"
python - "$json_out" "$html_out" <<'PY'
import json, sys
from pathlib import Path
report = json.loads(Path(sys.argv[1]).read_text())
html = Path(sys.argv[2]).read_text()
assert report["schema_version"] == "alignment_drift_report.v1"
assert report["status"] in {"clean", "semantic_drift"}
assert "demo-openai-compatible-secret" not in html
assert "raw_prompt" not in html
print(json.dumps({"status": report["status"], "event_count": report["summary"]["event_count"]}))
PY

echo "alignment drift report: deterministic offline evaluation passed"
