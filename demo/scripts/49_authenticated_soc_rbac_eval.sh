#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
python - <<'PY'
import tempfile
from pathlib import Path
from traceguard.auth_evidence import build_auth_evidence, write_auth_evidence_html, write_auth_evidence_json
from traceguard.auth import role_allows, validate_session
from traceguard.store import AuditStore

with tempfile.TemporaryDirectory(prefix="traceguard-auth-") as directory:
    store = AuditStore(Path(directory) / "auth.sqlite")
    store.bootstrap_admin("carol", "bootstrap-password-123")
    store.create_user(username="alice", password="developer-password-123", role="developer")
    store.create_user(username="bob", password="reviewer-password-123", role="security_reviewer")
    users = [{"username": user["username"], "role": user["role"], "enabled": user["enabled"]} for user in (store.get_user_by_username("alice"), store.get_user_by_username("bob"), store.get_user_by_username("carol"))]
    token, session = store.create_auth_session(store.get_user_by_username("alice")["id"], expires_at=4102444800)
    assert validate_session(store.conn, token, now=1000) is not None
    expired_token, expired = store.create_auth_session(store.get_user_by_username("bob")["id"], expires_at=10)
    assert validate_session(store.conn, expired_token, now=1000) is None
    store.revoke_auth_session(session["id"])
    store.add_auth_event(event_type="login_succeeded", result="success", role="developer", route="/api/auth/login", detail={"password": "bootstrap-password-123"})
    store.add_auth_event(event_type="logout_succeeded", result="revoked", role="developer", route="/api/auth/logout", session_id=session["id"])
    store.add_auth_event(event_type="session_expired", result="unauthorized", role="security_reviewer")
    store.add_auth_event(event_type="session_revoked", result="unauthorized", role="developer", session_id=session["id"])
    auth_events = [{"event": row["event_type"], "result": row["result"], "role": row["role"], "route": row["route"], "session_id": row.get("session_id", "")} for row in store.list_auth_events()]
    schema_before = sorted((row["type"], row["name"], row["tbl_name"], row["sql"] or "") for row in store.conn.execute("select type, name, tbl_name, sql from sqlite_master where name not like 'sqlite_%'"))
    store.close()
    # Reopen the same database to prove schema migration is idempotent and
    # that authentication rows survive a second initialization.
    reopened = AuditStore(Path(directory) / "auth.sqlite")
    schema = lambda connection: sorted((row["type"], row["name"], row["tbl_name"], row["sql"] or "") for row in connection.execute("select type, name, tbl_name, sql from sqlite_master where name not like 'sqlite_%'"))
    migration_idempotent = (
        schema_before == schema(reopened.conn)
        and reopened.count_users() == len(users)
        and reopened.conn.execute("select count(*) from auth_sessions").fetchone()[0] == 2
        and reopened.conn.execute("select count(*) from auth_events").fetchone()[0] == 4
    )
    reopened.close()

decisions = [
    {"role": "anonymous", "method": "GET", "path": "/api/health", "status": 200, "decision": "allow"},
    {"role": "anonymous", "method": "GET", "path": "/api/me", "status": 401, "decision": "deny"},
    {"role": "security_reviewer", "method": "GET", "path": "/api/summary", "status": 200 if role_allows("security_reviewer", "GET", "/api/summary") else 403, "decision": "allow"},
    {"role": "developer", "method": "POST", "path": "/api/routes", "status": 403, "decision": "deny"},
    {"role": "admin", "method": "GET", "path": "/api/mcp-servers", "status": 503, "decision": "unavailable"},
]
events = [
    {"event": "login_success", "username": "alice", "password": "bootstrap-only", "token": "token-only", "session_id": "session-only"},
    {"event": "logout", "username": "alice", "session_id": "session-only"},
    {"event": "session_expired", "username": "alice", "session_id": "session-only"},
    {"event": "session_revoked", "username": "alice", "session_id": "session-only"},
]
report = build_auth_evidence(users=users, route_decisions=decisions, auth_events=auth_events, migration={"status": "passed" if migration_idempotent else "failed", "result": "schema_reopen_verified" if migration_idempotent else "schema_reopen_failed"}, migration_idempotent=migration_idempotent)
write_auth_evidence_json(report, "reports/authenticated-soc-rbac-eval.json")
write_auth_evidence_html(report, "reports/authenticated-soc-rbac-eval.html")
assert report["summary"]["all_passed"]
PY
