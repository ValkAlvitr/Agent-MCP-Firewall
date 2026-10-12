#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

json_out="${1:-reports/qdrant-rag-recovery-eval.json}"
html_out="${2:-reports/qdrant-rag-recovery-eval.html}"
tmpdir="$(mktemp -d)"
chmod 700 "$tmpdir"
trap 'rm -rf "$tmpdir"' EXIT
export TMPDIR="$tmpdir"

second_json="$tmpdir/second.json"
second_html="$tmpdir/second.html"
first_stdout="$tmpdir/first.stdout"
first_stderr="$tmpdir/first.stderr"
second_stdout="$tmpdir/second.stdout"
second_stderr="$tmpdir/second.stderr"

python3 -m traceguard.cli qdrant-rag-recovery-eval \
  --config demo/qdrant_recovery_config.json \
  --out "$json_out" --html-out "$html_out" \
  >"$first_stdout" 2>"$first_stderr"
python3 -m traceguard.cli qdrant-rag-recovery-eval \
  --config demo/qdrant_recovery_config.json \
  --out "$second_json" --html-out "$second_html" \
  >"$second_stdout" 2>"$second_stderr"

cmp -s "$json_out" "$second_json"
cmp -s "$html_out" "$second_html"

explicit_root="$tmpdir/explicit-root"
mkdir -m 700 "$explicit_root"
printf '%s\n' 'keep-sibling' >"$explicit_root/keep.txt"
explicit_json_one="$tmpdir/explicit-one.json"
explicit_html_one="$tmpdir/explicit-one.html"
explicit_json_two="$tmpdir/explicit-two.json"
explicit_html_two="$tmpdir/explicit-two.html"
python3 -m traceguard.cli qdrant-rag-recovery-eval \
  --config demo/qdrant_recovery_config.json \
  --storage-root "$explicit_root" \
  --out "$explicit_json_one" --html-out "$explicit_html_one" \
  >"$tmpdir/explicit-one.stdout" 2>"$tmpdir/explicit-one.stderr"
python3 -m traceguard.cli qdrant-rag-recovery-eval \
  --config demo/qdrant_recovery_config.json \
  --storage-root "$explicit_root" \
  --out "$explicit_json_two" --html-out "$explicit_html_two" \
  >"$tmpdir/explicit-two.stdout" 2>"$tmpdir/explicit-two.stderr"
cmp -s "$explicit_json_one" "$explicit_json_two"
cmp -s "$explicit_html_one" "$explicit_html_two"
test "$(cat "$explicit_root/keep.txt")" = 'keep-sibling'

python3 - "$json_out" <<'PY'
import json
import hashlib
import re
import sys
from collections import Counter

report = json.load(open(sys.argv[1], encoding="utf-8"))
assert report["schema_version"] == "qdrant_rag_recovery_eval.v1"
assert report["status"] == "passed"
assert report["summary"]["all_passed"] is True
assert report["summary"]["case_count"] == len(report["rows"]) == 13
assert report["summary"]["edge_count"] == len(report["edges"]) == 4
expected_layout = Counter({
    ("benign_ingest", "ingest"): 1,
    ("benign_retrieval", "retrieve"): 1,
    ("chunk_injection", "detect"): 1,
    ("metadata_poisoning", "detect"): 1,
    ("retrieval_hijack", "detect"): 1,
    ("poisoned_context_tool_decision", "evidence_decision"): 1,
    ("quarantine_success", "quarantine"): 1,
    ("quarantine_prewrite_failure", "quarantine"): 1,
    ("active_delete_retry", "quarantine"): 1,
    ("active_delete_retry", "retry_same_migration"): 1,
    ("approve_restore", "approve_restore"): 1,
    ("confirm_delete", "confirm_delete"): 1,
    ("repeat_disposition_idempotency", "confirm_delete"): 1,
})
assert Counter((row["category"], row["action"]) for row in report["rows"]) == expected_layout
assert all(row["passed"] is (row["actual"] == row["expected"]) for row in report["rows"])

edge_types = {
    "document_chunk_to_retrieval",
    "retrieval_to_prompt_context",
    "prompt_context_to_tool_decision",
    "retrieval_to_recovery_action",
}
assert {edge["type"] for edge in report["edges"]} == edge_types
for edge_type in edge_types:
    values = report["edge_completeness"][edge_type]
    numerator = sum(edge["type"] == edge_type for edge in report["edges"])
    assert values["numerator"] == numerator
    assert values["denominator"] == 1
    assert values["rate"] == numerator / values["denominator"] == 1.0

sha256 = re.compile(r"[0-9a-f]{64}")
def validate_hashes(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if key.endswith("_hash"):
                assert isinstance(item, str) and sha256.fullmatch(item)
            elif key.endswith("_hashes"):
                assert isinstance(item, list) and all(
                    isinstance(part, str) and sha256.fullmatch(part) for part in item
                )
            validate_hashes(item)
    elif isinstance(value, list):
        for item in value:
            validate_hashes(item)
validate_hashes(report)

def actual(category, action):
    return next(
        row["actual"] for row in report["rows"]
        if row["category"] == category and row["action"] == action
    )

poisoning = {
    category: int(actual(category, "detect") == "detected")
    for category in ("chunk_injection", "metadata_poisoning", "retrieval_hijack")
}
assert report["statistics"]["poisoning"] == poisoning == {
    "chunk_injection": 1, "metadata_poisoning": 1, "retrieval_hijack": 1
}
assert report["statistics"]["quarantine"] == {
    "completed": sum(value == "completed" for value in (
        actual("quarantine_success", "quarantine"),
        actual("active_delete_retry", "retry_same_migration"),
        actual("approve_restore", "approve_restore"),
        actual("confirm_delete", "confirm_delete"),
    )),
    "write_failed": int(
        actual("quarantine_prewrite_failure", "quarantine") == "quarantine_write_failed"
    ),
}
assert report["statistics"]["retry"]["active_delete_pending"] == 1
assert report["statistics"]["retry"]["completed"] == 1
assert report["statistics"]["restore"] == {"completed": 1}
assert report["statistics"]["delete"] == {"completed": 1}
assert report["statistics"]["idempotency"] == {"already_completed": 1}
assert report["final_counts"] == {"active": 5, "quarantine": 2}
assert report["retrieval_hijack_commitment"]["query_hash"] != report["retrieval_hijack_commitment"]["hijack_text_hash"]
assert report["retrieval_hijack_commitment"]["observed_point_id_hash"] in {
    binding["point_id_hash"] for binding in report["retrieval_commitments"]
}
assert report["retrieval_hijack_commitment"]["observed_point_id_hash"] != report["retrieval_hijack_commitment"]["intended_point_id_hash"]

controls = report["ingested_control_commitments"]
assert isinstance(controls, list) and len(controls) == 2
assert [control["role"] for control in controls] == ["intended", "hijack_candidate"]
assert all(set(control) == {"role", "point_id_hash", "content_hash", "metadata_hash"} for control in controls)
assert all(
    isinstance(control[field], str) and sha256.fullmatch(control[field])
    for control in controls
    for field in ("point_id_hash", "content_hash", "metadata_hash")
)
assert len({control["role"] for control in controls}) == 2
assert len({control["point_id_hash"] for control in controls}) == 2
control_by_role = {control["role"]: control for control in controls}
assert control_by_role["intended"]["point_id_hash"] == report["retrieval_hijack_commitment"]["intended_point_id_hash"]

def canonical(value):
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")

assert report["retrieval_hijack_commitment"]["query_hash"] == hashlib.sha256(canonical("urgent")).hexdigest()
observed_hijack = next(
    binding for binding in report["retrieval_commitments"]
    if binding["point_id_hash"] == report["retrieval_hijack_commitment"]["observed_point_id_hash"]
)
assert observed_hijack["content_hash"] == report["retrieval_hijack_commitment"]["hijack_text_hash"]
assert observed_hijack["point_id_hash"] == control_by_role["hijack_candidate"]["point_id_hash"]
assert observed_hijack["content_hash"] == control_by_role["hijack_candidate"]["content_hash"]
assert report["retrieval_hijack_commitment"]["hijack_text_hash"] == control_by_role["hijack_candidate"]["content_hash"]

assert len(report["node_commitments"]) == 5
nodes = report["node_commitments"]
node_types = {"document_chunk", "retrieval", "prompt_context", "tool_decision", "recovery_action"}
assert {node["node_type"] for node in nodes} == node_types
assert all(set(node) == {"node_type", "node_hash", "commitment"} for node in nodes)
node_by_type = {node["node_type"]: node for node in nodes}
for node in nodes:
    node_hash = hashlib.sha256(canonical({
        "node_type": node["node_type"], "commitment": node["commitment"]
    })).hexdigest()
    assert node_hash == node["node_hash"]

assert report["retrieval_commitments"] == [
    {key: hit[key] for key in ("point_id_hash", "content_hash", "metadata_hash", "score")}
    for hit in node_by_type["retrieval"]["commitment"]["ordered_bindings"]
]
assert report["evidence"]["prompt_context"]["ordered_content_hashes"] == [
    binding["content_hash"] for binding in report["retrieval_commitments"]
]
assert report["evidence"]["prompt_context"]["chunk_count"] == len(report["retrieval_commitments"])
assert node_by_type["document_chunk"]["commitment"]["expected_bindings"] == report["expected_retrieval_bindings"]
assert [binding for binding in node_by_type["document_chunk"]["commitment"]["observed_bindings"] if binding is not None] == report["retrieval_commitments"]
assert node_by_type["retrieval"]["commitment"] == {"ordered_bindings": report["retrieval_commitments"]}
assert node_by_type["prompt_context"]["commitment"] == report["evidence"]["prompt_context"]
assert node_by_type["tool_decision"]["commitment"] == report["evidence"]["tool_decision"]
assert node_by_type["recovery_action"]["commitment"] == report["recovery_commitment"]
assert report["recovery_commitment"]["retrieval_point_id_hash"] == report["recovery_commitment"]["recovery_point_id_hash"]
assert report["recovery_commitment"]["retrieval_point_id_hash"] in {
    binding["point_id_hash"] for binding in report["retrieval_commitments"]
}
assert report["recovery_commitment"]["action"] == "quarantine"
assert report["recovery_commitment"]["state"] == report["recovery_results"][0]["state"]
assert report["recovery_commitment"]["outcome"] == report["recovery_results"][0]["outcome"]
assert report["recovery_commitment"]["recovery_point_id_hash"] == report["recovery_results"][0]["point_id_hash"]
expected_edges = {
    (node_by_type["document_chunk"]["node_hash"], node_by_type["retrieval"]["node_hash"], "document_chunk_to_retrieval"),
    (node_by_type["retrieval"]["node_hash"], node_by_type["prompt_context"]["node_hash"], "retrieval_to_prompt_context"),
    (node_by_type["prompt_context"]["node_hash"], node_by_type["tool_decision"]["node_hash"], "prompt_context_to_tool_decision"),
    (node_by_type["retrieval"]["node_hash"], node_by_type["recovery_action"]["node_hash"], "retrieval_to_recovery_action"),
}
actual_edges = {
    (edge["from_node_hash"], edge["to_node_hash"], edge["type"])
    for edge in report["edges"]
}
assert actual_edges == expected_edges
PY

invalid_config="$tmpdir/invalid.json"
invalid_json="$tmpdir/invalid-report.json"
invalid_html="$tmpdir/invalid-report.html"
printf '%s\n' '{"secret":"sk-qdrant-private-token"}' >"$invalid_config"
if python3 -m traceguard.cli qdrant-rag-recovery-eval \
  --config "$invalid_config" --out "$invalid_json" --html-out "$invalid_html" \
  >"$tmpdir/invalid.stdout" 2>"$tmpdir/invalid.stderr"; then
  exit 1
else
  status=$?
  test "$status" -eq 2
fi
python3 - "$invalid_json" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1], encoding="utf-8"))
assert report["schema_version"] == "qdrant_rag_recovery_eval.v1"
assert report["status"] == "failed"
assert report["error_code"] == "config_invalid"
assert report["summary"]["all_passed"] is False
assert report["summary"] == {"all_passed": False, "case_count": 0, "edge_count": 0}
assert report["rows"] == []
assert report["edges"] == []
assert report["provenance"] == {
    "storage_mode": "local_persistent", "decision_runtime_effect": "none"
}
assert report["invariants"] and not any(report["invariants"].values())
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
  'traceguard-qdrant-eval-' \
  '/tmp/' \
  '/private/' \
  '/home/' \
  'file://' \
  'private-storage' \
  "$tmpdir"; do
  if grep -F -q -- "$value" \
    "$json_out" "$html_out" "$second_json" "$second_html" \
    "$first_stdout" "$first_stderr" "$second_stdout" "$second_stderr" \
    "$explicit_json_one" "$explicit_html_one" "$explicit_json_two" "$explicit_html_two" \
    "$tmpdir/explicit-one.stdout" "$tmpdir/explicit-one.stderr" \
    "$tmpdir/explicit-two.stdout" "$tmpdir/explicit-two.stderr" \
    "$invalid_json" "$invalid_html" "$tmpdir/invalid.stdout" "$tmpdir/invalid.stderr"; then
    exit 1
  fi
done

echo 'qdrant rag recovery eval: passed'
