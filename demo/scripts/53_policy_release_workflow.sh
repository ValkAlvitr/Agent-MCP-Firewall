#!/usr/bin/env bash
set -euo pipefail

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

echo "=== Policy Release Workflow ==="
python3 - "${tmpdir}" <<'PY'
import json
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen

from traceguard.server import _make_handler
from traceguard.store import AuditStore

root = Path(sys.argv[1])
policy = root / "policy.json"
policy.write_text('{"sensitive_paths": [".env"]}\n', encoding="utf-8")
db = root / "audit.db"
server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(db, auth_bootstrap_username="admin", auth_bootstrap_password="demo-release-admin-password"))
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
base = f"http://127.0.0.1:{server.server_address[1]}"

def call(path, *, method="GET", payload=None, token=None):
    data = None if payload is None else json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(base + path, data=data, method=method, headers=headers)
    with urlopen(request) as response:
        return json.loads(response.read().decode())

def login(username, password):
    return call("/api/auth/login", method="POST", payload={"username": username, "password": password})["token"]

try:
    store = AuditStore(db)
    try:
        store.create_user(username="developer", password="demo-release-developer-password", role="developer")
        store.create_user(username="reviewer", password="demo-release-reviewer-password", role="security_reviewer")
    finally:
        store.close()
    admin = login("admin", "demo-release-admin-password")
    developer = login("developer", "demo-release-developer-password")
    reviewer = login("reviewer", "demo-release-reviewer-password")
    draft = call("/api/policy-releases", method="POST", token=developer, payload={"path": str(policy), "config": {"sensitive_paths": [".env", "~/.ssh/*"]}, "note": "protect credentials"})["release"]
    submitted = call(f"/api/policy-releases/{draft['id']}/submit", method="POST", token=developer)["release"]
    approved = call(f"/api/policy-releases/{draft['id']}/review", method="POST", token=reviewer, payload={"decision": "approve", "comment": "security reviewed"})["release"]
    published = call(f"/api/policy-releases/{draft['id']}/publish", method="POST", token=admin)["release"]
    before_rollback = policy.read_text(encoding="utf-8")
    rolled_back = call(f"/api/policy-releases/{draft['id']}/rollback", method="POST", token=admin)["release"]
    print(json.dumps({"draft": draft["status"], "submitted": submitted["status"], "approved": approved["status"], "published": published["status"], "rolled_back": rolled_back["status"], "published_file_changed": "~/.ssh/*" in before_rollback}, indent=2))
finally:
    server.shutdown(); server.server_close(); thread.join(timeout=2)
PY
echo "policy release workflow passed"
