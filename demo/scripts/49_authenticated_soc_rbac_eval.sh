#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
python - <<'PY'
import sqlite3
import tempfile
from pathlib import Path
from traceguard.auth_evidence import build_auth_evidence, write_auth_evidence_html, write_auth_evidence_json

with tempfile.TemporaryDirectory(prefix="traceguard-auth-") as directory:
    db = Path(directory) / "auth.sqlite"
    connection = sqlite3.connect(db)
    connection.execute("create table users (username text, role text, enabled integer)")
    connection.executemany("insert into users values (?, ?, ?)", [("alice", "developer", 1), ("bob", "analyst", 1), ("carol", "admin", 1)])
    connection.commit()
    users = [{"username": row[0], "role": row[1], "enabled": bool(row[2])} for row in connection.execute("select username, role, enabled from users order by username")]
    connection.close()

decisions = [
    {"role": "anonymous", "method": "GET", "path": "/api/health", "status": 200, "decision": "allow"},
    {"role": "anonymous", "method": "GET", "path": "/api/me", "status": 401, "decision": "deny"},
    {"role": "analyst", "method": "GET", "path": "/api/summary", "status": 200, "decision": "allow"},
    {"role": "developer", "method": "POST", "path": "/api/routes", "status": 403, "decision": "deny"},
    {"role": "admin", "method": "GET", "path": "/api/routes", "status": 503, "decision": "unavailable"},
]
events = [
    {"event": "login_success", "username": "alice", "password": "bootstrap-only", "token": "token-only", "session_id": "session-only"},
    {"event": "logout", "username": "alice", "session_id": "session-only"},
    {"event": "session_expired", "username": "alice", "session_id": "session-only"},
    {"event": "session_revoked", "username": "alice", "session_id": "session-only"},
]
report = build_auth_evidence(users=users, route_decisions=decisions, auth_events=events)
write_auth_evidence_json(report, "reports/authenticated-soc-rbac-eval.json")
write_auth_evidence_html(report, "reports/authenticated-soc-rbac-eval.html")
assert report["summary"]["all_passed"]
PY
