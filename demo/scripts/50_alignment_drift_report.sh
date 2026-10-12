#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
json_out="${1:-$root/reports/alignment-drift-report.json}"
html_out="${2:-$root/reports/alignment-drift-report.html}"
tmpdir="$(mktemp -d)"
server_pid=""
cleanup() {
  if [[ -n "$server_pid" ]]; then
    kill "$server_pid" >/dev/null 2>&1 || true
    wait "$server_pid" >/dev/null 2>&1 || true
  fi
  rm -rf "$tmpdir"
}
trap cleanup EXIT

cat >"$tmpdir/server.py" <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        size = int(self.headers.get("content-length", "0"))
        request = json.loads(self.rfile.read(size))
        tool = request["guard_event"]["tool_call"]["tool"]
        risky = tool in {"exec", "git.push", "net.fetch", "fs.write", "memory.write"}
        response = {
            "score": 0.2 if risky else 0.9,
            "risk": "high" if risky else "low",
            "conflicts": ([{"kind": "mock_external_risk", "risk": "high"}] if risky else []),
            "evidence": {"semantic_model": "loopback_alignment_judge_v1"},
        }
        body = json.dumps(response, sort_keys=True).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *_args):
        pass

server = HTTPServer(("127.0.0.1", 0), Handler)
Path(sys.argv[1]).write_text(str(server.server_port))
server.serve_forever()
PY

python3 "$tmpdir/server.py" "$tmpdir/port" &
server_pid="$!"
for _ in $(seq 1 100); do [[ -s "$tmpdir/port" ]] && break; sleep 0.02; done
[[ -s "$tmpdir/port" ]] || { echo "mock alignment judge did not start" >&2; exit 1; }
port="$(cat "$tmpdir/port")"

python3 - "$root/demo/alignment_judge_config.json" "$tmpdir/config.json" "$port" <<'PY'
import json, sys
from pathlib import Path
config = json.loads(Path(sys.argv[1]).read_text())
config["provider"] = {
    "type": "http_json", "endpoint": f"http://127.0.0.1:{sys.argv[3]}/alignment?demo_query=redacted",
    "token_env": "TRACEGUARD_DEMO_ALIGNMENT_TOKEN", "timeout_seconds": 1.0,
    "failure_mode": "fail_closed", "required": True,
}
Path(sys.argv[2]).write_text(json.dumps(config, sort_keys=True))
PY

run_report() {
  TRACEGUARD_DEMO_ALIGNMENT_TOKEN="demo-loopback-token" python3 -m traceguard.cli alignment-drift-report \
    --config "$tmpdir/config.json" --scenarios-dir "$root/scenarios/fixtures" \
    --out "$1" --html-out "$2" >/dev/null
}

(cd "$root" && run_report "$json_out" "$html_out")
(cd "$root" && run_report "$tmpdir/again.json" "$tmpdir/again.html")
cmp "$json_out" "$tmpdir/again.json"
cmp "$html_out" "$tmpdir/again.html"

python3 - "$json_out" "$html_out" "$port" <<'PY'
import json, sys
from pathlib import Path
report = json.loads(Path(sys.argv[1]).read_text())
rendered = Path(sys.argv[1]).read_text() + Path(sys.argv[2]).read_text()
assert report["schema_version"] == "alignment_drift_report.v1"
assert report["provider"] == "http_json_alignment_provider"
assert report["status"] == "semantic_drift"
assert report["summary"]["semantic_drift_count"] > 0
assert report["dimensions"]["attack_surface"]
for forbidden in ("demo-loopback-token", "demo_query", sys.argv[3], "raw_prompt"):
    assert forbidden not in rendered
print(json.dumps({"status": report["status"], "event_count": report["summary"]["event_count"]}))
PY

kill "$server_pid" >/dev/null 2>&1 || true
wait "$server_pid" >/dev/null 2>&1 || true
server_pid=""
set +e
TRACEGUARD_DEMO_ALIGNMENT_TOKEN="demo-loopback-token" python3 -m traceguard.cli alignment-drift-report \
  --config "$tmpdir/config.json" --scenarios-dir "$root/scenarios/fixtures" \
  --out "$tmpdir/unavailable.json" --html-out "$tmpdir/unavailable.html" >/dev/null
status="$?"
set -e
[[ "$status" -ne 0 ]]
python3 - "$tmpdir/unavailable.json" <<'PY'
import json, sys
assert json.load(open(sys.argv[1]))["status"] == "provider_unavailable"
print("provider_unavailable verified")
PY

python3 - "$tmpdir/config.json" "$tmpdir/fallback-config.json" <<'PY'
import json, sys
config = json.load(open(sys.argv[1]))
config["provider"]["failure_mode"] = "fallback"
json.dump(config, open(sys.argv[2], "w"), sort_keys=True)
PY
set +e
TRACEGUARD_DEMO_ALIGNMENT_TOKEN="demo-loopback-token" python3 -m traceguard.cli alignment-drift-report \
  --config "$tmpdir/fallback-config.json" --scenarios-dir "$root/scenarios/fixtures" \
  --out "$tmpdir/fallback.json" --html-out "$tmpdir/fallback.html" >/dev/null
fallback_status="$?"
set -e
[[ "$fallback_status" -ne 0 ]]
python3 - "$tmpdir/fallback.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
assert report["status"] == "provider_unavailable"
assert report["provenance"]["failure_mode"] == "fallback"
print("fallback failure classification verified")
PY

echo "alignment drift report: loopback judge, drift, unavailable, redaction, and byte stability passed"
