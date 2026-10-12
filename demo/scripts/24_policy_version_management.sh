#!/usr/bin/env bash
set -euo pipefail

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

echo "=== Policy Version Management ==="
echo "Goal: save multiple policy versions, diff them, and roll back through the console API."
echo

python3 - "${tmpdir}" <<'PY'
import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen
import sys

from traceguard.server import _make_handler

tmpdir = Path(sys.argv[1])
db_path = tmpdir / "audit.db"
policy_path = tmpdir / "versioned-policy.json"
policy_path.write_text(
    json.dumps(
        {
            "sensitive_paths": [".env"],
            "secret_keys": ["token"],
            "dangerous_exec_patterns": ["curl.*\\|\\s*bash"],
        },
        ensure_ascii=False,
        indent=2,
    )
    + "\n",
    encoding="utf-8",
)

server = ThreadingHTTPServer(
    ("127.0.0.1", 0),
    _make_handler(
        db_path,
        auth_bootstrap_username="admin",
        auth_bootstrap_password="demo-policy-version-password",
    ),
)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
base_url = f"http://127.0.0.1:{server.server_address[1]}"

def request(path, payload=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if payload is None:
        req = Request(f"{base_url}{path}", headers=headers)
        with urlopen(req) as response:
            return json.loads(response.read().decode("utf-8"))
    data = json.dumps(payload).encode("utf-8")
    req = Request(f"{base_url}{path}", data=data, headers=headers, method="POST")
    with urlopen(req) as response:
        return json.loads(response.read().decode("utf-8"))

try:
    token = request(
        "/api/auth/login",
        {"username": "admin", "password": "demo-policy-version-password"},
    )["token"]
    first = request(
        "/api/policy",
        {
            "action": "save",
            "path": str(policy_path),
            "config": {
                "sensitive_paths": [".env"],
                "secret_keys": ["token"],
                "dangerous_exec_patterns": ["curl.*\\|\\s*bash"],
            },
            "note": "baseline",
        },
        token,
    )
    second = request(
        "/api/policy",
        {
            "action": "save",
            "path": str(policy_path),
            "config": {
                "sensitive_paths": [".env", "~/.ssh/*"],
                "secret_keys": ["token", "authorization"],
                "dangerous_exec_patterns": ["curl.*\\|\\s*bash", "base64.*\\|\\s*bash"],
            },
            "note": "tighten ssh and auth",
        },
        token,
    )
    versions = request(f"/api/policy-versions?path={policy_path}", token=token)
    diff = request(
        "/api/policy",
        {
            "action": "diff",
            "left": first["policy"]["config"],
            "right": second["policy"]["config"],
        },
        token,
    )
    rollback = request(
        "/api/policy",
        {
            "action": "rollback",
            "path": str(policy_path),
            "version_id": first["policy"]["version_id"],
        },
        token,
    )
    print(json.dumps(
        {
            "version_count": len(versions["versions"]),
            "current_version": versions["current"]["version"],
            "diff_sensitive_paths_added": diff["policy"]["diff"]["sensitive_paths"]["added"],
            "rolled_back_to": rollback["policy"]["rolled_back_to"]["version"],
            "new_current_version": rollback["policy"]["current"]["version"],
        },
        indent=2,
    ))
finally:
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)
PY

echo
echo "=== output artifacts ==="
echo "policy: ${tmpdir}/versioned-policy.json"
