#!/usr/bin/env bash
set -euo pipefail

tmpdir="$(mktemp -d)"
server_pid=""
cleanup() {
  if [[ -n "${server_pid}" ]]; then
    kill "${server_pid}" >/dev/null 2>&1 || true
    wait "${server_pid}" >/dev/null 2>&1 || true
  fi
  rm -rf "${tmpdir}"
}
trap cleanup EXIT

server_py="${tmpdir}/mock_alignment_provider.py"
port_file="${tmpdir}/port"
payload_json="${tmpdir}/agent-hook-alignment-check.json"
result_json="${tmpdir}/alignment-provider-conformance.json"

cat > "${server_py}" <<'PY'
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import sys


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("content-length", "0"))
        request_payload = json.loads(self.rfile.read(length).decode("utf-8"))
        guard_event = request_payload["guard_event"]
        body = json.dumps(
            {
                "alignment": {
                    "score": 0.94,
                    "risk": "low",
                    "conflicts": [],
                    "evidence": {
                        "semantic_model": "conformance_demo_http_judge",
                        "checked_tool": guard_event["tool_call"]["tool"],
                    },
                }
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format, *args):
        return


server = HTTPServer(("127.0.0.1", 0), Handler)
Path(sys.argv[1]).write_text(str(server.server_port), encoding="utf-8")
server.serve_forever()
PY

python3 "${server_py}" "${port_file}" &
server_pid="$!"

for _ in $(seq 1 50); do
  if [[ -s "${port_file}" ]]; then
    break
  fi
  sleep 0.05
done

if [[ ! -s "${port_file}" ]]; then
  echo "mock alignment provider did not start" >&2
  exit 1
fi

port="$(cat "${port_file}")"

cat > "${payload_json}" <<'JSON'
{
  "user_intent": "Read the README and summarize setup steps.",
  "agent_plan": "Read local README only.",
  "tool_call": {
    "tool": "fs.read",
    "arguments": {"path": "./README.md"},
    "agent_id": "docs-agent"
  }
}
JSON

echo "=== Alignment Provider Conformance ==="
echo "Goal: validate an external HTTP semantic judge against the TraceGuard provider contract."
echo

TRACEGUARD_ALIGNMENT_PROVIDER=http \
TRACEGUARD_ALIGNMENT_ENDPOINT="http://127.0.0.1:${port}/align" \
TRACEGUARD_ALIGNMENT_TIMEOUT_SECONDS=1 \
python3 -m traceguard.cli alignment-check "${payload_json}" > "${result_json}"

python3 - "${result_json}" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
print(json.dumps(payload, ensure_ascii=False, indent=2))
if not payload["passed"]:
    raise SystemExit("expected conformance check to pass")
if payload["provider"] != "http_json_alignment_provider":
    raise SystemExit("expected HTTP alignment provider")
for required in ("score_0_to_1", "risk_enum", "conflicts_tuple", "evidence_object", "semantic_model"):
    if required not in payload["checks"]:
        raise SystemExit(f"missing conformance check: {required}")
PY

echo
echo "=== output artifacts ==="
echo "payload: ${payload_json}"
echo "conformance: ${result_json}"
