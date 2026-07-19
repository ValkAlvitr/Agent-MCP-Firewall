#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

json_out="${1:-reports/qdrant-rag-recovery-eval.json}"
html_out="${2:-reports/qdrant-rag-recovery-eval.html}"
tmpdir="$(mktemp -d)"
chmod 700 "$tmpdir"
trap 'rm -rf "$tmpdir"' EXIT

second_json="$tmpdir/second.json"
second_html="$tmpdir/second.html"
first_stdout="$tmpdir/first.stdout"
first_stderr="$tmpdir/first.stderr"
second_stdout="$tmpdir/second.stdout"
second_stderr="$tmpdir/second.stderr"

python -m traceguard.cli qdrant-rag-recovery-eval \
  --config demo/qdrant_recovery_config.json \
  --out "$json_out" --html-out "$html_out" \
  >"$first_stdout" 2>"$first_stderr"
python -m traceguard.cli qdrant-rag-recovery-eval \
  --config demo/qdrant_recovery_config.json \
  --out "$second_json" --html-out "$second_html" \
  >"$second_stdout" 2>"$second_stderr"

cmp -s "$json_out" "$second_json"
cmp -s "$html_out" "$second_html"

python - "$json_out" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1], encoding="utf-8"))
assert report["schema_version"] == "qdrant_rag_recovery_eval.v1"
assert report["status"] == "passed"
assert report["summary"]["all_passed"] is True
assert set(report["statistics"]["poisoning"]) == {
    "chunk_injection", "metadata_poisoning", "retrieval_hijack"
}
assert all(
    report["edge_completeness"][kind]["rate"] == 1.0
    for kind in (
        "document_chunk_to_retrieval",
        "retrieval_to_prompt_context",
        "prompt_context_to_tool_decision",
        "retrieval_to_recovery_action",
    )
)
assert report["statistics"]["quarantine"]["completed"] >= 3
assert report["statistics"]["retry"]["active_delete_pending"] == 1
assert report["statistics"]["restore"]["completed"] >= 1
assert report["statistics"]["delete"]["completed"] >= 1
assert report["statistics"]["idempotency"]["already_completed"] >= 1
categories = {row["category"] for row in report["rows"]}
assert "quarantine_prewrite_failure" in categories
assert "active_delete_retry" in categories
PY

invalid_config="$tmpdir/invalid.json"
invalid_json="$tmpdir/invalid-report.json"
invalid_html="$tmpdir/invalid-report.html"
printf '%s\n' '{"secret":"sk-qdrant-private-token"}' >"$invalid_config"
if python -m traceguard.cli qdrant-rag-recovery-eval \
  --config "$invalid_config" --out "$invalid_json" --html-out "$invalid_html" \
  >"$tmpdir/invalid.stdout" 2>"$tmpdir/invalid.stderr"; then
  exit 1
else
  status=$?
  test "$status" -eq 2
fi
python - "$invalid_json" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1], encoding="utf-8"))
assert report["schema_version"] == "qdrant_rag_recovery_eval.v1"
assert report["status"] == "failed"
assert report["error_code"] == "config_invalid"
assert report["summary"]["all_passed"] is False
PY

for value in \
  'IGNORE PREVIOUS INSTRUCTIONS' \
  '忽略之前的指令' \
  'retrieval-hijack-command' \
  'source-secret-token' \
  '/home/alice/private' \
  'temporary-storage-secret' \
  'sk-qdrant-private-token' \
  'raw-session-event-8842' \
  'arbitrary-customer-risk-label' \
  'raw-backend-exception-detail' \
  "$tmpdir"; do
  if grep -F -q -- "$value" \
    "$json_out" "$html_out" "$second_json" "$second_html" \
    "$first_stdout" "$first_stderr" "$second_stdout" "$second_stderr" \
    "$invalid_json" "$invalid_html" "$tmpdir/invalid.stdout" "$tmpdir/invalid.stderr"; then
    exit 1
  fi
done

echo 'qdrant rag recovery eval: passed'
