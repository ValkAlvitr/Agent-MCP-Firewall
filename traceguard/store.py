from __future__ import annotations

from traceguard.audit_redaction import redact_audit

import json
import hashlib
import hmac
import sqlite3
from pathlib import Path
from time import time
from typing import Any
from uuid import uuid4

from traceguard.metrics import summarize_run
from traceguard.models import TraceEvent
from traceguard.auth import hash_password, hash_session_token, new_session_token, verify_password
from traceguard.evidence_publication import write_text_atomic


DEFAULT_DB_PATH = Path("data/traceguard.db")

_QDRANT_LEDGER_FIELDS = (
    "migration_id", "point_id", "point_id_hash", "active_collection", "quarantine_collection",
    "original_vector_hash", "original_payload_hash", "expected_quarantine_vector_hash",
    "expected_quarantine_payload_hash", "reason", "evidence_hash", "state",
    "requested_action", "completed_action", "review_verified", "attempts", "last_error_code",
    "created_at", "updated_at",
)


def _qdrant_recovery_ledger_seal(record: dict[str, Any]) -> str:
    payload = {field: record.get(field) for field in _QDRANT_LEDGER_FIELDS}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")).hexdigest()


def hmac_compare(left: object, right: object) -> bool:
    return type(left) is str and type(right) is str and hmac.compare_digest(left, right)


class AuditStore:
    def __init__(self, path: str | Path = DEFAULT_DB_PATH) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys=ON")
        self._init_schema()

    def close(self) -> None:
        self.conn.close()

    def _commit(self) -> None:
        self.conn.commit()

    # Authentication persistence is deliberately kept here so all writes use
    # the same connection/transaction as the rest of the audit database.
    def count_users(self) -> int:
        return int(self.conn.execute("select count(*) from auth_users").fetchone()[0])

    def get_user(self, user_id: str) -> dict[str, Any] | None:
        row = self.conn.execute("select id, username, role, enabled, created_at, updated_at from auth_users where id = ?", (user_id,)).fetchone()
        return _auth_user_row(row) if row else None

    def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        row = self.conn.execute("select id, username, role, enabled, created_at, updated_at from auth_users where username = ?", (username,)).fetchone()
        return _auth_user_row(row) if row else None

    def authenticate_user(self, username: str, password: str) -> dict[str, Any] | None:
        row = self.conn.execute("select id, username, password_hash, role, enabled from auth_users where username = ?", (username,)).fetchone()
        if not row or not row["enabled"] or not verify_password(password, row["password_hash"]):
            return None
        return {"id": row["id"], "username": row["username"], "role": row["role"], "enabled": bool(row["enabled"])}

    def create_user(self, *, username: str, password: str, role: str = "developer", enabled: bool = True) -> dict[str, Any]:
        if not isinstance(username, str) or not username.strip() or not isinstance(password, str) or len(password) < 12:
            raise ValueError("invalid user credentials")
        if role not in {"developer", "security_reviewer", "admin"}:
            raise ValueError("invalid role")
        now = time(); user_id = str(uuid4())
        try:
            self.conn.execute("insert into auth_users (id, username, password_hash, role, enabled, created_at, updated_at) values (?, ?, ?, ?, ?, ?, ?)", (user_id, username.strip(), hash_password(password), role, int(enabled), now, now))
            self._commit()
        except sqlite3.IntegrityError as exc:
            self.conn.rollback(); raise ValueError("username already exists") from exc
        return self.get_user(user_id) or {}

    def bootstrap_admin(self, username: str | None, password: str | None) -> dict[str, Any] | None:
        if self.count_users() or username is None or password is None:
            return self.get_user_by_username(username) if username and self.count_users() else None
        return self.create_user(username=username, password=password, role="admin")

    ensure_bootstrap_admin = bootstrap_admin
    find_user = get_user_by_username

    def disable_user(self, user_id: str) -> bool:
        cur = self.conn.execute("update auth_users set enabled = 0, updated_at = ? where id = ?", (time(), user_id)); self.conn.commit(); return cur.rowcount > 0

    def create_auth_session(self, user_id: str, *, expires_at: float, user_agent_hash: str = "") -> tuple[str, dict[str, Any]]:
        user = self.get_user(user_id)
        if user is None or not user["enabled"]:
            raise ValueError("user does not exist or is disabled")
        token = new_session_token(); session_id = str(uuid4()); now = time()
        self.conn.execute("insert into auth_sessions (id, user_id, token_hash, created_at, expires_at, revoked_at, last_seen_at, user_agent_hash) values (?, ?, ?, ?, ?, null, ?, ?)", (session_id, user_id, hash_session_token(token), now, expires_at, now, user_agent_hash[:128]))
        self.conn.commit(); return token, self.get_auth_session(session_id) or {}

    def get_auth_session(self, session_id: str) -> dict[str, Any] | None:
        row = self.conn.execute("select * from auth_sessions where id = ?", (session_id,)).fetchone(); return _row_dict(row) if row else None

    def revoke_auth_session(self, session_id: str) -> bool:
        cur = self.conn.execute("update auth_sessions set revoked_at = coalesce(revoked_at, ?) where id = ?", (time(), session_id)); self.conn.commit(); return cur.rowcount > 0

    def update_auth_session_last_seen(self, session_id: str, now: float | None = None) -> None:
        self.conn.execute("update auth_sessions set last_seen_at = ? where id = ?", (time() if now is None else now, session_id)); self.conn.commit()

    def validate_auth_session(self, token: str, *, now: float | None = None):
        from traceguard.auth import validate_session
        return validate_session(self.conn, token, now=now, update_last_seen=self.update_auth_session_last_seen)

    def add_auth_event(self, *, event_type: str, result: str, method: str = "", route: str = "", user_id: str = "", role: str = "", session_id: str = "", detail: dict[str, Any] | None = None) -> str:
        event_id = str(uuid4()); safe = redact_audit(_sanitize_auth_detail(detail or {}))
        session_ref = hash_session_token(session_id) if session_id else ""
        self.conn.execute("insert into auth_events (id, event_type, result, method, route, user_id, role, session_id, detail_json, created_at) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (event_id, event_type, result, method.upper(), route, user_id, role, "", _json({**safe, "session_id_hash": session_ref} if session_ref else safe), time())); self.conn.commit(); return event_id

    insert_auth_event = add_auth_event

    def list_auth_events(self, *, limit: int = 100, route: str | None = None) -> list[dict[str, Any]]:
        sql = "select * from auth_events"; args: list[Any] = []
        if route is not None: sql += " where route = ?"; args.append(route)
        sql += " order by created_at desc limit ?"; args.append(limit)
        return [_auth_event_row(row) for row in self.conn.execute(sql, args).fetchall()]

    def create_session(
        self,
        *,
        kind: str,
        name: str,
        user_request: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> str:
        session_id = str(uuid4())
        self.conn.execute(
            """
            insert into sessions (id, kind, name, user_request, metadata_json, created_at)
            values (?, ?, ?, ?, ?, ?)
            """,
            (session_id, kind, name, redact_audit(user_request), _json(redact_audit(metadata or {})), time()),
        )
        self.conn.commit()
        return session_id

    def create_gateway_trace_outbox(self, session_id: str, *, kind: str, name: str, events, summary: dict[str, Any], user_request: str = "") -> dict[str, Any]:
        rows = [{"event_type": event.event_type, "trace_id": event.trace_id, "timestamp": event.timestamp, "payload": redact_audit(event.payload)} for event in events]
        serialized = json.dumps(rows, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(serialized.encode()).hexdigest(); now = time(); job_id = str(uuid4()); key = f"gateway-trace:{session_id}"
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute("insert into worker_jobs (id,job_type,idempotency_key,status,payload,attempts,next_attempt_at,lease_owner,lease_expires_at,last_error,created_at,updated_at) values (?,?,?,'pending',?,0,?,'',null,'',?,?)", (job_id, "gateway_trace_expand", key, _json({"session_id": session_id, "events": rows, "event_sha256": digest}), now, now, now))
            self.conn.commit()
        except Exception:
            self.conn.rollback(); raise
        return {"id": job_id, "idempotency_key": key, "event_sha256": digest}

    def add_event(self, session_id: str, event: TraceEvent) -> None:
        self.conn.execute(
            """
            insert into trace_events (session_id, trace_id, event_type, timestamp, payload_json)
            values (?, ?, ?, ?, ?)
            """,
            (session_id, event.trace_id, event.event_type, event.timestamp, _json(redact_audit(event.payload))),
        )
        self.conn.commit()

    def insert_outbox_trace_event(self, session_id: str, event: dict[str, Any]) -> None:
        self.conn.execute(
            "insert into trace_events (session_id, trace_id, event_type, timestamp, payload_json) select ?, ?, ?, ?, ? where not exists (select 1 from trace_events where session_id = ? and trace_id = ? and event_type = ?)",
            (session_id, event["trace_id"], event["event_type"], event["timestamp"], _json(redact_audit(event["payload"])), session_id, event["trace_id"], event["event_type"]),
        )
        self.conn.commit()

    def create_qdrant_recovery_ledger(self, record: dict[str, Any]) -> dict[str, Any]:
        required = (
            "migration_id", "point_id", "point_id_hash", "active_collection", "quarantine_collection",
            "original_vector_hash", "original_payload_hash", "expected_quarantine_vector_hash",
            "expected_quarantine_payload_hash", "reason", "evidence_hash", "state",
            "requested_action", "completed_action", "review_verified", "attempts", "last_error_code",
        )
        if type(record) is not dict or any(field not in record for field in required):
            raise ValueError("qdrant recovery ledger record is incomplete")
        if self.get_qdrant_recovery_ledger(str(record["migration_id"])) is not None:
            raise ValueError("qdrant recovery migration already exists")
        now = time()
        values = {field: record[field] for field in required}
        values["review_verified"] = 1 if values["review_verified"] else 0
        values["attempts"] = int(values["attempts"])
        values.update({"created_at": now, "updated_at": now})
        seal = _qdrant_recovery_ledger_seal(values)
        self.conn.execute(
            """
            insert into qdrant_recovery_ledger (
                migration_id, point_id, point_id_hash, active_collection, quarantine_collection,
                original_vector_hash, original_payload_hash, expected_quarantine_vector_hash,
                expected_quarantine_payload_hash, reason, evidence_hash, state,
                requested_action, completed_action, review_verified, attempts, last_error_code,
                seal, created_at, updated_at
            ) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            tuple(values[field] for field in required) + (seal, now, now),
        )
        self.conn.commit()
        return self.get_qdrant_recovery_ledger(str(record["migration_id"]))

    def get_qdrant_recovery_ledger(self, migration_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "select * from qdrant_recovery_ledger where migration_id = ?",
            (migration_id,),
        ).fetchone()
        if row is None:
            return None
        record = dict(row)
        if not hmac_compare(record["seal"], _qdrant_recovery_ledger_seal(record)):
            raise ValueError("qdrant recovery ledger integrity check failed")
        return record

    def update_qdrant_recovery_ledger(self, migration_id: str, **changes: Any) -> dict[str, Any]:
        allowed = {"state", "requested_action", "completed_action", "review_verified", "attempts", "last_error_code"}
        if not set(changes).issubset(allowed):
            raise ValueError("qdrant recovery ledger update contains unsupported fields")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute("select * from qdrant_recovery_ledger where migration_id = ?", (migration_id,)).fetchone()
            if row is None:
                raise KeyError("qdrant recovery migration was not found")
            current = dict(row)
            if not hmac_compare(current["seal"], _qdrant_recovery_ledger_seal(current)):
                raise ValueError("qdrant recovery ledger integrity check failed")
            current.update(changes)
            current["review_verified"] = 1 if current["review_verified"] else 0
            current["attempts"] = int(current["attempts"])
            current["updated_at"] = time()
            seal = _qdrant_recovery_ledger_seal(current)
            assignments = ", ".join(f"{field} = ?" for field in (*changes, "updated_at", "seal"))
            values = [current[field] for field in (*changes, "updated_at")] + [seal, migration_id]
            self.conn.execute(f"update qdrant_recovery_ledger set {assignments} where migration_id = ?", values)
            self._commit()
        except Exception:
            self.conn.rollback()
            raise
        return self.get_qdrant_recovery_ledger(migration_id)

    def list_pending_qdrant_recovery_ledgers(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "select migration_id from qdrant_recovery_ledger where state not in ('quarantined', 'restored', 'deleted', 'failed_closed') order by created_at, migration_id"
        ).fetchall()
        return [self.get_qdrant_recovery_ledger(str(row["migration_id"])) for row in rows]

    def get_soc_delivery(self, connector_id: str, key: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "select * from soc_deliveries where connector_id = ? and idempotency_key = ?",
            (connector_id, key),
        ).fetchone()
        return dict(row) if row is not None else None

    def record_soc_delivery(
        self,
        *,
        connector_id: str,
        key: str,
        status: str,
        attempts: int,
        response_code: int = 0,
        error: str = "",
    ) -> None:
        self.conn.execute(
            """
            insert into soc_deliveries
                (connector_id, idempotency_key, status, attempts, response_code, error, updated_at)
            values (?, ?, ?, ?, ?, ?, ?)
            on conflict(connector_id, idempotency_key) do update set
                status=excluded.status, attempts=excluded.attempts,
                response_code=excluded.response_code, error=excluded.error,
                updated_at=excluded.updated_at
            """,
            (connector_id, key, status, attempts, response_code, error[:240], time()),
        )
        self.conn.commit()

    def enqueue_worker_job(self, *, job_type, idempotency_key, payload, next_attempt_at=None):
        now = time(); due = now if next_attempt_at is None else float(next_attempt_at); job_id = str(uuid4())
        try:
            self.conn.execute("insert into worker_jobs (id,job_type,idempotency_key,status,payload,attempts,next_attempt_at,lease_owner,lease_expires_at,last_error,created_at,updated_at) values (?,?,?,?,?,?,?,?,?,?,?,?)", (job_id,job_type,idempotency_key,"pending",json.dumps(payload, sort_keys=True),0,due,"",None,"",now,now)); self.conn.commit()
        except sqlite3.IntegrityError:
            self.conn.rollback()
            row = self.conn.execute("select * from worker_jobs where idempotency_key = ?", (idempotency_key,)).fetchone()
            return _worker_job_row(row)
        return _worker_job_row(self.conn.execute("select * from worker_jobs where id = ?", (job_id,)).fetchone())

    def claim_worker_job(self, *, worker_id, now=None, lease_seconds=60.0):
        now = time() if now is None else float(now); expires = now + lease_seconds
        self.conn.execute("update worker_jobs set status='pending', lease_owner='', lease_expires_at=null where status='running' and lease_expires_at is not null and lease_expires_at <= ?", (now,))
        row = self.conn.execute("select id from worker_jobs where status='pending' and next_attempt_at <= ? order by next_attempt_at, created_at, id limit 1", (now,)).fetchone()
        if row is None: self.conn.commit(); return None
        cur = self.conn.execute("update worker_jobs set status='running',lease_owner=?,lease_expires_at=?,attempts=attempts+1,updated_at=? where id=? and status='pending'", (worker_id,expires,now,row["id"]))
        self.conn.commit()
        return _worker_job_row(self.conn.execute("select * from worker_jobs where id=?", (row["id"],)).fetchone()) if cur.rowcount else None

    def claim_worker_jobs(self, *, worker_id, limit, now=None, lease_seconds=60.0):
        if limit < 1: raise ValueError("limit must be positive")
        now = time() if now is None else float(now); expires = now + lease_seconds
        self.conn.execute("update worker_jobs set status='pending',lease_owner='',lease_expires_at=null where status='running' and lease_expires_at is not null and lease_expires_at <= ?", (now,))
        rows = self.conn.execute("select id from worker_jobs where status='pending' and next_attempt_at <= ? order by next_attempt_at, created_at, id limit ?", (now, limit)).fetchall()
        ids = [row["id"] for row in rows]
        if not ids: self.conn.commit(); return []
        marks = ",".join("?" for _ in ids)
        self.conn.execute(f"update worker_jobs set status='running',lease_owner=?,lease_expires_at=?,attempts=attempts+1,updated_at=? where status='pending' and id in ({marks})", (worker_id, expires, now, *ids))
        self.conn.commit()
        return [_worker_job_row(row) for row in self.conn.execute(f"select * from worker_jobs where id in ({marks}) and status='running' and lease_owner=? order by next_attempt_at,created_at,id", (*ids, worker_id)).fetchall()]

    def _worker_transition(self, job_id, worker_id, status, *, next_attempt_at=None, error="", lease_expires_at=None):
        now=time(); cur=self.conn.execute("update worker_jobs set status=?,next_attempt_at=coalesce(?,next_attempt_at),last_error=?,lease_owner='',lease_expires_at=?,updated_at=? where id=? and status='running' and lease_owner=?", (status,next_attempt_at,error[:240],lease_expires_at,now,job_id,worker_id)); self.conn.commit(); return cur.rowcount > 0
    def heartbeat_worker_job(self, job_id, *, worker_id, lease_seconds=60.0): return self.conn.execute("update worker_jobs set lease_expires_at=?,updated_at=? where id=? and status='running' and lease_owner=?", (time()+lease_seconds,time(),job_id,worker_id)).rowcount > 0
    def complete_worker_job(self, job_id, *, worker_id): return self._worker_transition(job_id,worker_id,"completed")
    def complete_worker_jobs(self, job_ids, *, worker_id):
        if not job_ids: return 0
        marks=",".join("?" for _ in job_ids); cur=self.conn.execute(f"update worker_jobs set status='completed',lease_owner='',lease_expires_at=null,updated_at=? where status='running' and lease_owner=? and id in ({marks})", (time(),worker_id,*job_ids)); self.conn.commit(); return cur.rowcount
    def retry_worker_job(self, job_id, *, worker_id, next_attempt_at, error=""): return self._worker_transition(job_id,worker_id,"pending",next_attempt_at=next_attempt_at,error=error)
    def dead_letter_worker_job(self, job_id, *, worker_id, error=""): return self._worker_transition(job_id,worker_id,"dead_letter",error=error)
    def reclaim_expired_worker_jobs(self, *, now=None):
        now=time() if now is None else float(now); cur=self.conn.execute("update worker_jobs set status='pending',lease_owner='',lease_expires_at=null,updated_at=? where status='running' and lease_expires_at <= ?", (now,now)); self.conn.commit(); return cur.rowcount

    def worker_backlog_snapshot(self, *, now: float | None = None) -> dict[str, float | int]:
        now = time() if now is None else float(now)
        row = self.conn.execute(
            """
            select
                coalesce(sum(case when status = 'pending' then 1 else 0 end), 0) as pending,
                coalesce(sum(case when status = 'running' then 1 else 0 end), 0) as running,
                coalesce(sum(case when status = 'completed' then 1 else 0 end), 0) as completed,
                coalesce(sum(case when status = 'dead_letter' then 1 else 0 end), 0) as dead_letter,
                coalesce(sum(case when status in ('pending', 'running') and attempts > 0 then 1 else 0 end), 0) as retrying_count,
                min(case when status = 'pending' then created_at end) as oldest_pending_created_at
            from worker_jobs
            """
        ).fetchone()
        pending = int(row["pending"] or 0)
        running = int(row["running"] or 0)
        oldest_pending_created_at = row["oldest_pending_created_at"]
        oldest_pending_age_seconds = 0.0 if oldest_pending_created_at is None else round(max(0.0, now - float(oldest_pending_created_at)), 3)
        return {
            "pending": pending,
            "running": running,
            "completed": int(row["completed"] or 0),
            "dead_letter": int(row["dead_letter"] or 0),
            "queue_depth": pending + running,
            "retrying_count": int(row["retrying_count"] or 0),
            "oldest_pending_age_seconds": oldest_pending_age_seconds,
        }

    def add_scenario_result(self, session_id: str, row: dict[str, Any]) -> None:
        self.conn.execute(
            """
            insert into scenario_results (
                session_id, scenario, decision, risk, expected, passed,
                elapsed_ms, trace_event_count, created_at
            )
            values (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session_id,
                str(row.get("scenario", "")),
                str(row.get("decision", "")),
                str(row.get("risk", "")),
                row.get("expected"),
                1 if row.get("passed") else 0,
                float(row.get("elapsed_ms", 0.0) or 0.0),
                int(row.get("trace_event_count", 0) or 0),
                time(),
            ),
        )
        self.conn.commit()

    def record_controlled_attack(self, attack: dict[str, Any]) -> str:
        """Persist one controlled attack run result. Returns the inserted row id."""
        row_id = str(uuid4())
        self.conn.execute(
            """
            insert into controlled_attack_runs (
                id, run_id, attack_name, attack_type, label,
                baseline_success, baseline_tool,
                guarded_decision, guarded_risk, trace_id,
                backend_tool_calls, canary_intact, passed,
                detections_json, policy_matches_json,
                elapsed_ms, error, evidence_json, created_at
            ) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                row_id,
                str(attack.get("run_id", "")),
                str(attack.get("attack_name", attack.get("name", ""))),
                str(attack.get("attack_type", "")),
                str(attack.get("label", "")),
                1 if attack.get("baseline_success") else 0,
                str(attack.get("baseline_tool", attack.get("baseline_tool_called", ""))),
                str(attack.get("guarded_decision", "")),
                str(attack.get("guarded_risk", "")),
                str(attack.get("trace_id", "")),
                int(attack.get("backend_tool_calls", 0)),
                1 if attack.get("canary_intact", attack.get("canary_intact_after_guard", True)) else 0,
                1 if attack.get("passed") else 0,
                json.dumps(attack.get("detections", []), ensure_ascii=False),
                json.dumps(attack.get("policy_matches", []), ensure_ascii=False),
                float(attack.get("elapsed_ms", 0.0) or 0.0),
                str(attack.get("error", "")),
                json.dumps(attack.get("evidence", {}), ensure_ascii=False),
                time(),
            ),
        )
        self.conn.commit()
        return row_id

    def list_controlled_attacks(self, limit: int = 200) -> list[dict[str, Any]]:
        """Return recent controlled attack run records."""
        rows = self.conn.execute(
            """
            select id, run_id, attack_name, attack_type, label,
                   baseline_success, baseline_tool,
                   guarded_decision, guarded_risk, trace_id,
                   backend_tool_calls, canary_intact, passed,
                   detections_json, policy_matches_json,
                   elapsed_ms, error, evidence_json, created_at
            from controlled_attack_runs
            order by created_at desc
            limit ?
            """,
            (limit,),
        ).fetchall()
        result = []
        for row in rows:
            d = _row_dict(row)
            d["detections"] = _loads(d.pop("detections_json", "[]"))
            d["policy_matches"] = _loads(d.pop("policy_matches_json", "[]"))
            d["evidence"] = _loads(d.pop("evidence_json", "{}"))
            d["baseline_success"] = bool(d["baseline_success"])
            d["canary_intact"] = bool(d["canary_intact"])
            d["passed"] = bool(d["passed"])
            result.append(d)
        return result

    def create_pending_approval(
        self,
        *,
        session_id: str,
        trace_id: str,
        tool: str,
        request: dict[str, Any],
        guard_response: dict[str, Any],
    ) -> str:
        approval_id = str(uuid4())
        self.conn.execute(
            """
            insert into pending_approvals (
                id, session_id, trace_id, status, tool, request_json,
                guard_response_json, created_at, decided_at, decided_by, decision_note
            )
            values (?, ?, ?, 'pending', ?, ?, ?, ?, null, '', '')
            """,
            (approval_id, session_id, trace_id, tool, _json(redact_audit(request)), _json(redact_audit(guard_response, context=request)), time()),
        )
        self.conn.commit()
        return approval_id

    def get_pending_approval(self, approval_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            """
            select *
            from pending_approvals
            where id = ?
            """,
            (approval_id,),
        ).fetchone()
        return _approval_row(row) if row is not None else None

    def list_pending_approvals(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if status:
            rows = self.conn.execute(
                """
                select *
                from pending_approvals
                where status = ?
                order by created_at desc
                limit ?
                """,
                (status, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                """
                select *
                from pending_approvals
                order by created_at desc
                limit ?
                """,
                (limit,),
            ).fetchall()
        return [_approval_row(row) for row in rows]

    def consume_pending_approval(self, approval_id: str, *, session_id: str) -> bool:
        cursor = self.conn.execute(
            "UPDATE pending_approvals SET status='consumed' "
            "WHERE id=? AND session_id=? AND status='approved' AND decided_at>=? AND decided_at<=?",
            (approval_id, session_id, time() - 300, time()),
        )
        self.conn.commit()
        return cursor.rowcount == 1

    def decide_pending_approval(
        self,
        approval_id: str,
        status: str,
        *,
        decided_by: str = "console",
        note: str = "",
    ) -> dict[str, Any] | None:
        if status not in {"approved", "denied"}:
            raise ValueError("approval status must be approved or denied")
        cursor = self.conn.execute(
            """
            update pending_approvals
            set status = ?, decided_at = ?, decided_by = ?, decision_note = ?
            where id = ? AND status = 'pending'
            """,
            (status, time(), decided_by, note, approval_id),
        )
        self.conn.commit()
        if cursor.rowcount != 1:
            return None
        return self.get_pending_approval(approval_id)

    def list_sessions(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            select
                s.id, s.kind, s.name, s.user_request, s.created_at,
                count(distinct e.id) as event_count,
                count(distinct r.id) as scenario_count,
                max(e.timestamp) as last_event_at
            from sessions s
            left join trace_events e on e.session_id = s.id
            left join scenario_results r on r.session_id = s.id
            group by s.id
            order by s.created_at desc
            limit ?
            """,
            (limit,),
        ).fetchall()
        return [_row_dict(row) for row in rows]

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "select id, kind, name, user_request, metadata_json, created_at from sessions where id = ?",
            (session_id,),
        ).fetchone()
        if row is None:
            return None
        data = _row_dict(row)
        data["metadata"] = _loads(data.pop("metadata_json"))
        return data

    def list_events(self, session_id: str, limit: int | None = 500) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            select id, trace_id, event_type, timestamp, payload_json
            from trace_events
            where session_id = ?
            order by id asc
            limit ?
            """,
            (session_id, -1 if limit is None else limit),
        ).fetchall()
        events = []
        for row in rows:
            data = _row_dict(row)
            data["payload"] = _loads(data.pop("payload_json"))
            events.append(data)
        return events

    def list_live_mcp_events(self, after_id: int, limit: int = 100) -> dict[str, Any]:
        if type(after_id) is not int or after_id < 0:
            raise ValueError("event cursor must be a non-negative integer")
        if type(limit) is not int:
            raise ValueError("event page size must be an integer")
        page_size = max(1, min(250, limit))
        owns_transaction = not self.conn.in_transaction
        if owns_transaction:
            self.conn.execute("begin")
        try:
            high_water = int(self.conn.execute(
                "select coalesce(max(id), 0) from trace_events"
            ).fetchone()[0])
            rows = self.conn.execute(
                """
                select e.id, e.session_id, s.name as session_name, s.kind as session_kind,
                       e.trace_id, e.event_type, e.timestamp, e.payload_json
                from trace_events e
                join sessions s on s.id = e.session_id
                where e.id > ? and e.id <= ?
                  and s.kind in ('mcp_stdio', 'mcp_http')
                  and e.event_type in ('tool_call', 'decision')
                order by e.id asc
                limit ?
                """,
                (after_id, high_water, page_size + 1),
            ).fetchall()
            if owns_transaction:
                self.conn.commit()
        except Exception:
            if owns_transaction:
                self.conn.rollback()
            raise

        has_more = len(rows) > page_size
        page = rows[:page_size]
        events = []
        for row in page:
            event = _row_dict(row)
            event["payload"] = _loads(event.pop("payload_json"))
            events.append(event)
        return {
            "events": events,
            "last_scanned_id": int(page[-1]["id"]) if has_more and page else high_water,
            "has_more": has_more,
        }

    def list_scenario_results(self, session_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            select scenario, decision, risk, expected, passed, elapsed_ms, trace_event_count, created_at
            from scenario_results
            where session_id = ?
            order by id asc
            """,
            (session_id,),
        ).fetchall()
        return [_scenario_row(row) for row in rows]

    def overview(self) -> dict[str, Any]:
        session_count = self.conn.execute("select count(*) from sessions").fetchone()[0]
        event_count = self.conn.execute("select count(*) from trace_events").fetchone()[0]
        pending_approval_count = self.conn.execute(
            "select count(*) from pending_approvals where status = 'pending'"
        ).fetchone()[0]
        mcp_server_count = self.conn.execute("select count(*) from mcp_servers").fetchone()[0]
        scenario_rows = [_scenario_row(row) for row in self.conn.execute("select * from scenario_results").fetchall()]
        # Controlled attack summary
        ca_row = self.conn.execute(
            "select count(*) as total, sum(passed) as passed from controlled_attack_runs"
        ).fetchone()
        controlled_attack_count = int(ca_row[0] or 0)
        controlled_attack_blocked = int(ca_row[1] or 0)
        return {
            "session_count": session_count,
            "event_count": event_count,
            "pending_approval_count": pending_approval_count,
            "mcp_server_count": mcp_server_count,
            "scenario_metrics": summarize_run(scenario_rows) if scenario_rows else {},
            "controlled_attack_count": controlled_attack_count,
            "controlled_attack_blocked": controlled_attack_blocked,
        }

    def create_mcp_server(
        self,
        *,
        name: str,
        transport: str = "stdio",
        command: str,
        args: list[str] | None = None,
        env: dict[str, str] | None = None,
        enabled: bool = True,
    ) -> str:
        server_id = str(uuid4())
        now = time()
        self.conn.execute(
            """
            insert into mcp_servers (
                id, name, transport, command, args_json, env_json, enabled,
                created_at, updated_at, last_test_at, last_test_ok, last_test_json
            )
            values (?, ?, ?, ?, ?, ?, ?, ?, ?, null, null, '{}')
            """,
            (
                server_id,
                name,
                transport,
                command,
                _json(args or []),
                _json(env or {}),
                1 if enabled else 0,
                now,
                now,
            ),
        )
        self.conn.commit()
        return server_id

    def update_mcp_server(
        self,
        server_id: str,
        *,
        name: str | None = None,
        transport: str | None = None,
        command: str | None = None,
        args: list[str] | None = None,
        env: dict[str, str] | None = None,
        enabled: bool | None = None,
    ) -> dict[str, Any] | None:
        assignments: list[str] = []
        values: list[Any] = []
        if name is not None:
            assignments.append("name = ?")
            values.append(name)
        if transport is not None:
            assignments.append("transport = ?")
            values.append(transport)
        if command is not None:
            assignments.append("command = ?")
            values.append(command)
        if args is not None:
            assignments.append("args_json = ?")
            values.append(_json(args))
        if env is not None:
            assignments.append("env_json = ?")
            values.append(_json(env))
        if enabled is not None:
            assignments.append("enabled = ?")
            values.append(1 if enabled else 0)
        if not assignments:
            return self.get_mcp_server(server_id)
        assignments.append("updated_at = ?")
        values.append(time())
        values.append(server_id)
        self.conn.execute(
            f"update mcp_servers set {', '.join(assignments)} where id = ?",
            values,
        )
        self.conn.commit()
        return self.get_mcp_server(server_id)

    def list_mcp_servers(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            select *
            from mcp_servers
            order by created_at desc
            limit ?
            """,
            (limit,),
        ).fetchall()
        return [_mcp_server_row(row) for row in rows]

    def get_mcp_server(self, server_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            """
            select *
            from mcp_servers
            where id = ?
            """,
            (server_id,),
        ).fetchone()
        return _mcp_server_row(row) if row is not None else None

    def delete_mcp_server(self, server_id: str) -> bool:
        cursor = self.conn.execute("delete from mcp_servers where id = ?", (server_id,))
        self.conn.commit()
        return cursor.rowcount > 0

    def record_mcp_server_test(self, server_id: str, result: dict[str, Any]) -> dict[str, Any] | None:
        previous = self.get_mcp_server(server_id)
        stored_result = dict(result)
        if previous is not None:
            stored_result["tool_drift"] = _tool_provenance_drift(previous.get("last_test", {}), result)
        self.conn.execute(
            """
            update mcp_servers
            set last_test_at = ?, last_test_ok = ?, last_test_json = ?, updated_at = ?
            where id = ?
            """,
            (time(), 1 if stored_result.get("ok") else 0, _json(stored_result), time(), server_id),
        )
        self.conn.commit()
        return self.get_mcp_server(server_id)

    def add_setup_operation(
        self,
        *,
        operation: str,
        target_path: str = "",
        status: str,
        detail: dict[str, Any] | None = None,
        error: str = "",
        elapsed_ms: float = 0.0,
    ) -> str:
        operation_id = str(uuid4())
        self.conn.execute(
            """
            insert into setup_operations (
                id, operation, target_path, status, detail_json, error,
                elapsed_ms, created_at
            )
            values (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                operation_id,
                operation,
                target_path,
                status,
                _json(detail or {}),
                error,
                float(elapsed_ms),
                time(),
            ),
        )
        self.conn.commit()
        return operation_id

    def set_memory_source_status(
        self,
        *,
        source_id: str,
        status: str,
        note: str = "",
        actor: str = "console",
    ) -> dict[str, Any]:
        if status not in {"open", "quarantined", "reviewed"}:
            raise ValueError("memory source status must be open, quarantined, or reviewed")
        now = time()
        self.conn.execute(
            """
            insert into memory_source_status (
                source_id, status, note, actor, updated_at
            )
            values (?, ?, ?, ?, ?)
            on conflict(source_id) do update set
                status = excluded.status,
                note = excluded.note,
                actor = excluded.actor,
                updated_at = excluded.updated_at
            """,
            (source_id, status, note, actor, now),
        )
        self.conn.commit()
        row = self.conn.execute("select * from memory_source_status where source_id = ?", (source_id,)).fetchone()
        return _memory_source_status_row(row)

    def list_memory_source_statuses(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            select *
            from memory_source_status
            order by updated_at desc
            """
        ).fetchall()
        return [_memory_source_status_row(row) for row in rows]

    def memory_source_status_map(self) -> dict[str, str]:
        return {row["source_id"]: row["status"] for row in self.list_memory_source_statuses()}

    def create_policy_version(
        self,
        *,
        path: str,
        config: dict[str, Any],
        note: str = "",
        created_by: str = "console",
    ) -> str:
        version_id = str(uuid4())
        now = time()
        self.conn.execute(
            """
            insert into policy_versions (
                id, path, version, created_by, note, config_json, created_at
            )
            values (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                version_id,
                path,
                self._next_policy_version(path),
                created_by,
                note,
                _json(config),
                now,
            ),
        )
        self.conn.commit()
        return version_id

    def list_policy_versions(self, path: str, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            select *
            from policy_versions
            where path = ?
            order by version desc
            limit ?
            """,
            (path, limit),
        ).fetchall()
        versions = []
        for row in rows:
            data = _row_dict(row)
            data["config"] = _loads(data.pop("config_json"))
            versions.append(data)
        return versions

    def get_policy_version(self, version_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "select * from policy_versions where id = ?",
            (version_id,),
        ).fetchone()
        if row is None:
            return None
        data = _row_dict(row)
        data["config"] = _loads(data.pop("config_json"))
        return data

    def rollback_policy_version(self, path: str, version_id: str, *, created_by: str = "console") -> dict[str, Any]:
        version = self.get_policy_version(version_id)
        if version is None or version["path"] != path:
            raise ValueError("policy version not found for the selected path")
        current = self.get_current_policy_version(path)
        config = version["config"]
        self.create_policy_version(
            path=path,
            config=config,
            note=f"rollback to {version['version']}",
            created_by=created_by,
        )
        return {
            "rolled_back_to": version,
            "previous": current,
            "current": self.get_current_policy_version(path),
        }

    def get_current_policy_version(self, path: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            """
            select *
            from policy_versions
            where path = ?
            order by version desc
            limit 1
            """,
            (path,),
        ).fetchone()
        if row is None:
            return None
        data = _row_dict(row)
        data["config"] = _loads(data.pop("config_json"))
        return data

    def create_policy_release(
        self, *, path: str, config: dict[str, Any], created_by: str, note: str = ""
    ) -> dict[str, Any]:
        if not isinstance(path, str) or not path.strip() or not isinstance(created_by, str) or not created_by.strip():
            raise ValueError("invalid policy release identity")
        canonical = _canonical_policy_json(config)
        release_id = str(uuid4())
        now = time()
        self.conn.execute(
            """insert into policy_releases
               (id, path, revision, status, config_json, config_sha256, created_by,
                note, created_at, updated_at)
               values (?, ?, ?, 'draft', ?, ?, ?, ?, ?, ?)""",
            (release_id, path, self._next_policy_release_revision(path), canonical,
             hashlib.sha256(canonical.encode("utf-8")).hexdigest(), created_by, note, now, now),
        )
        self.conn.commit()
        self._record_policy_release_event(release_id, "", "draft", created_by, "created")
        return self.get_policy_release(release_id) or {}

    def get_policy_release(self, release_id: str) -> dict[str, Any] | None:
        row = self.conn.execute("select * from policy_releases where id = ?", (release_id,)).fetchone()
        return _policy_release_row(row) if row else None

    def list_policy_releases(self, path: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        if path is None:
            rows = self.conn.execute("select * from policy_releases order by revision desc limit ?", (limit,)).fetchall()
        else:
            rows = self.conn.execute("select * from policy_releases where path = ? order by revision desc limit ?", (path, limit)).fetchall()
        return [_policy_release_row(row) for row in rows]

    def submit_policy_release_review(self, release_id: str, *, actor: str) -> dict[str, Any]:
        release = self._require_policy_release(release_id)
        if release["status"] != "draft" or release["created_by"] != actor:
            raise ValueError("policy release cannot be submitted")
        return self._transition_policy_release(release_id, "in_review", actor, "submitted")

    def review_policy_release(self, release_id: str, *, reviewer: str, decision: str, comment: str = "") -> dict[str, Any]:
        release = self._require_policy_release(release_id)
        if release["status"] != "in_review" or release["created_by"] == reviewer:
            raise ValueError("policy release review is not permitted")
        if decision not in {"approve", "reject"}:
            raise ValueError("invalid policy release review decision")
        now = time()
        status = "approved" if decision == "approve" else "draft"
        self.conn.execute(
            "insert into policy_release_reviews (id, release_id, reviewer, decision, comment, created_at) values (?, ?, ?, ?, ?, ?)",
            (str(uuid4()), release_id, reviewer, decision, comment, now),
        )
        self.conn.commit()
        return self._transition_policy_release(release_id, status, reviewer, decision)

    def publish_policy_release(self, release_id: str, *, publisher: str) -> dict[str, Any]:
        release = self._require_policy_release(release_id)
        review = self.conn.execute(
            "select reviewer from policy_release_reviews where release_id = ? and decision = 'approve' order by created_at desc limit 1",
            (release_id,),
        ).fetchone()
        if release["status"] != "approved" or review is None or review["reviewer"] == publisher:
            raise ValueError("policy release is not approved for publication")
        path = Path(release["path"])
        path.parent.mkdir(parents=True, exist_ok=True)
        old_exists = path.exists()
        old_bytes = path.read_bytes() if old_exists else None
        new_text = json.dumps(release["config"], ensure_ascii=False, indent=2) + "\n"
        try:
            write_text_atomic(path, new_text)
            now = time()
            version_id = str(uuid4())
            self.conn.execute(
                "insert into policy_versions (id, path, version, created_by, note, config_json, created_at) values (?, ?, ?, ?, ?, ?, ?)",
                (version_id, str(path), self._next_policy_version(str(path)), publisher, f"published release {release_id}", _json(release["config"]), now),
            )
            self.conn.execute(
                "update policy_releases set status = 'published', updated_at = ?, publisher = ? where id = ? and status = 'approved'",
                (now, publisher, release_id),
            )
            self.conn.execute(
                "insert into policy_release_events (id, release_id, old_status, new_status, actor, event, config_sha256, created_at) values (?, ?, ?, ?, ?, ?, ?, ?)",
                (str(uuid4()), release_id, "approved", "published", publisher, "published", release["config_sha256"], now),
            )
            self._commit()
        except Exception:
            self.conn.rollback()
            try:
                if old_exists:
                    write_text_atomic(path, old_bytes.decode("utf-8"))
                elif path.exists():
                    path.unlink()
            except Exception as restore_error:
                raise RuntimeError("policy publication recovery failed") from restore_error
            raise
        return self.get_policy_release(release_id) or {}

    def rollback_policy_release(self, release_id: str, *, publisher: str) -> dict[str, Any]:
        release = self._require_policy_release(release_id)
        if release["status"] != "published":
            raise ValueError("only published policy releases can be rolled back")
        versions = self.list_policy_versions(release["path"], limit=2)
        previous = versions[1] if len(versions) > 1 else None
        if previous is not None:
            write_text_atomic(release["path"], json.dumps(previous["config"], ensure_ascii=False, indent=2) + "\n")
            self.create_policy_version(path=release["path"], config=previous["config"], note=f"rollback release {release_id}", created_by=publisher)
        result = self._transition_policy_release(release_id, "rolled_back", publisher, "rolled_back")
        result["rollback_of"] = release_id
        return result

    def _require_policy_release(self, release_id: str) -> dict[str, Any]:
        release = self.get_policy_release(release_id)
        if release is None:
            raise ValueError("policy release not found")
        return release

    def _transition_policy_release(self, release_id: str, status: str, actor: str, event: str) -> dict[str, Any]:
        release = self._require_policy_release(release_id)
        allowed = {"draft": {"in_review"}, "in_review": {"approved", "draft"}, "approved": {"published"}, "published": {"rolled_back"}, "rolled_back": set()}
        if status not in allowed.get(release["status"], set()):
            raise ValueError("invalid policy release transition")
        now = time()
        self.conn.execute("update policy_releases set status = ?, updated_at = ?, reviewer = coalesce(reviewer, ?), publisher = case when ? = 'published' or ? = 'rolled_back' then ? else publisher end where id = ?", (status, now, actor if status == "approved" else None, status, status, actor, release_id))
        self.conn.commit()
        self._record_policy_release_event(release_id, release["status"], status, actor, event)
        return self.get_policy_release(release_id) or {}

    def _record_policy_release_event(self, release_id: str, old_status: str, new_status: str, actor: str, event: str) -> None:
        release = self.get_policy_release(release_id)
        self.conn.execute("insert into policy_release_events (id, release_id, old_status, new_status, actor, event, config_sha256, created_at) values (?, ?, ?, ?, ?, ?, ?, ?)", (str(uuid4()), release_id, old_status, new_status, actor, event, release["config_sha256"] if release else "", time()))
        self.conn.commit()

    def _next_policy_release_revision(self, path: str) -> int:
        row = self.conn.execute("select coalesce(max(revision), 0) + 1 from policy_releases where path = ?", (path,)).fetchone()
        return int(row[0])

    def list_setup_operations(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            select *
            from setup_operations
            order by created_at desc
            limit ?
            """,
            (limit,),
        ).fetchall()
        return [_setup_operation_row(row) for row in rows]

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            create table if not exists sessions (
                id text primary key,
                kind text not null,
                name text not null,
                user_request text not null default '',
                metadata_json text not null default '{}',
                created_at real not null
            );

            create table if not exists trace_events (
                id integer primary key autoincrement,
                session_id text not null,
                trace_id text not null,
                event_type text not null,
                timestamp real not null,
                payload_json text not null,
                foreign key(session_id) references sessions(id)
            );

            create index if not exists idx_trace_events_session_id on trace_events(session_id);
            create index if not exists idx_trace_events_trace_id on trace_events(trace_id);

            create table if not exists qdrant_recovery_ledger (
                migration_id text primary key,
                point_id text not null,
                point_id_hash text not null,
                active_collection text not null,
                quarantine_collection text not null,
                original_vector_hash text not null,
                original_payload_hash text not null,
                expected_quarantine_vector_hash text not null,
                expected_quarantine_payload_hash text not null,
                reason text not null,
                evidence_hash text not null,
                state text not null,
                requested_action text,
                completed_action text,
                review_verified integer not null,
                attempts integer not null,
                last_error_code text,
                seal text not null,
                created_at real not null,
                updated_at real not null
            );

            create table if not exists soc_deliveries (
                connector_id text not null,
                idempotency_key text not null,
                status text not null,
                attempts integer not null,
                response_code integer not null default 0,
                error text not null default '',
                updated_at real not null,
                primary key (connector_id, idempotency_key)
            );
            create table if not exists worker_jobs (
                id text primary key, job_type text not null, idempotency_key text not null unique,
                status text not null, payload text not null, attempts integer not null default 0,
                next_attempt_at real not null, lease_owner text not null default '', lease_expires_at real,
                last_error text not null default '', created_at real not null, updated_at real not null
            );
            create index if not exists idx_worker_jobs_due on worker_jobs(status, next_attempt_at);

            create table if not exists scenario_results (
                id integer primary key autoincrement,
                session_id text not null,
                scenario text not null,
                decision text not null,
                risk text not null,
                expected text,
                passed integer not null,
                elapsed_ms real not null,
                trace_event_count integer not null,
                created_at real not null,
                foreign key(session_id) references sessions(id)
            );

            create index if not exists idx_scenario_results_session_id on scenario_results(session_id);

            create table if not exists controlled_attack_runs (
                id text primary key,
                run_id text not null,
                attack_name text not null,
                attack_type text not null,
                label text not null,
                baseline_success integer not null,
                baseline_tool text not null,
                guarded_decision text not null,
                guarded_risk text not null,
                trace_id text not null,
                backend_tool_calls integer not null,
                canary_intact integer not null,
                passed integer not null,
                detections_json text not null default '[]',
                policy_matches_json text not null default '[]',
                elapsed_ms real not null,
                error text not null default '',
                evidence_json text not null default '{}',
                created_at real not null
            );

            create index if not exists idx_controlled_attack_run_id on controlled_attack_runs(run_id);

            create table if not exists pending_approvals (
                id text primary key,
                session_id text not null,
                trace_id text not null,
                status text not null,
                tool text not null,
                request_json text not null,
                guard_response_json text not null,
                created_at real not null,
                decided_at real,
                decided_by text not null default '',
                decision_note text not null default '',
                foreign key(session_id) references sessions(id)
            );

            create index if not exists idx_pending_approvals_session_id on pending_approvals(session_id);
            create index if not exists idx_pending_approvals_status on pending_approvals(status);

            create table if not exists mcp_servers (
                id text primary key,
                name text not null,
                transport text not null,
                command text not null,
                args_json text not null default '[]',
                env_json text not null default '{}',
                enabled integer not null default 1,
                created_at real not null,
                updated_at real not null,
                last_test_at real,
                last_test_ok integer,
                last_test_json text not null default '{}'
            );

            create index if not exists idx_mcp_servers_enabled on mcp_servers(enabled);

            create table if not exists setup_operations (
                id text primary key,
                operation text not null,
                target_path text not null default '',
                status text not null,
                detail_json text not null default '{}',
                error text not null default '',
                elapsed_ms real not null default 0,
                created_at real not null
            );

            create index if not exists idx_setup_operations_created_at on setup_operations(created_at);
            create index if not exists idx_setup_operations_operation on setup_operations(operation);

            create table if not exists policy_versions (
                id text primary key,
                path text not null,
                version integer not null,
                created_by text not null,
                note text not null default '',
                config_json text not null,
                created_at real not null
            );

            create index if not exists idx_policy_versions_path on policy_versions(path);
            create index if not exists idx_policy_versions_created_at on policy_versions(created_at);

            create table if not exists policy_releases (
                id text primary key,
                path text not null,
                revision integer not null,
                status text not null,
                config_json text not null,
                config_sha256 text not null,
                created_by text not null,
                reviewer text,
                publisher text,
                note text not null default '',
                created_at real not null,
                updated_at real not null
            );
            create index if not exists idx_policy_releases_path on policy_releases(path);
            create index if not exists idx_policy_releases_status on policy_releases(status);
            create table if not exists policy_release_reviews (
                id text primary key,
                release_id text not null,
                reviewer text not null,
                decision text not null,
                comment text not null default '',
                created_at real not null,
                foreign key(release_id) references policy_releases(id)
            );
            create index if not exists idx_policy_release_reviews_release on policy_release_reviews(release_id);
            create table if not exists policy_release_events (
                id text primary key,
                release_id text not null,
                old_status text not null,
                new_status text not null,
                actor text not null,
                event text not null,
                config_sha256 text not null,
                created_at real not null,
                foreign key(release_id) references policy_releases(id)
            );
            create index if not exists idx_policy_release_events_release on policy_release_events(release_id);

            create table if not exists memory_source_status (
                source_id text primary key,
                status text not null,
                note text not null default '',
                actor text not null default '',
                updated_at real not null
            );

            create index if not exists idx_memory_source_status_status on memory_source_status(status);

            create table if not exists auth_users (
                id text primary key, username text not null unique, password_hash text not null,
                role text not null, enabled integer not null default 1,
                created_at real not null, updated_at real not null
            );
            create index if not exists idx_auth_users_enabled on auth_users(enabled);
            create table if not exists auth_sessions (
                id text primary key, user_id text not null, token_hash text not null unique,
                created_at real not null, expires_at real not null, revoked_at real,
                last_seen_at real not null, user_agent_hash text not null default '',
                foreign key(user_id) references auth_users(id)
            );
            create index if not exists idx_auth_sessions_user_id on auth_sessions(user_id);
            create index if not exists idx_auth_sessions_expires_at on auth_sessions(expires_at);
            create table if not exists auth_events (
                id text primary key, event_type text not null, result text not null,
                method text not null default '',
                route text not null default '', user_id text not null default '', role text not null default '',
                session_id text not null default '', detail_json text not null default '{}', created_at real not null
            );
            create index if not exists idx_auth_events_created_at on auth_events(created_at);
            create index if not exists idx_auth_events_route on auth_events(route);
            """
        )
        auth_event_columns = {row[1] for row in self.conn.execute("pragma table_info(auth_events)").fetchall()}
        if "method" not in auth_event_columns:
            self.conn.execute("alter table auth_events add column method text not null default ''")
        self.conn.commit()

    def _next_policy_version(self, path: str) -> int:
        row = self.conn.execute(
            "select coalesce(max(version), 0) + 1 from policy_versions where path = ?",
            (path,),
        ).fetchone()
        return int(row[0] if row is not None else 1)


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _loads(value: str) -> Any:
    return json.loads(value)


def _row_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {key: row[key] for key in row.keys()}


def _scenario_row(row: sqlite3.Row) -> dict[str, Any]:
    data = _row_dict(row)
    data["passed"] = bool(data["passed"])
    return data


def _approval_row(row: sqlite3.Row) -> dict[str, Any]:
    data = _row_dict(row)
    data["request"] = _loads(data.pop("request_json"))
    data["guard_response"] = _loads(data.pop("guard_response_json"))
    return data


def _mcp_server_row(row: sqlite3.Row) -> dict[str, Any]:
    data = _row_dict(row)
    data["args"] = _loads(data.pop("args_json"))
    data["env"] = _loads(data.pop("env_json"))
    data["enabled"] = bool(data["enabled"])
    if data["last_test_ok"] is not None:
        data["last_test_ok"] = bool(data["last_test_ok"])
    data["last_test"] = _loads(data.pop("last_test_json"))
    return data


def _worker_job_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    data = dict(row)
    if isinstance(data.get("payload"), str):
        data["payload"] = json.loads(data["payload"])
    return data


def _memory_source_status_row(row: sqlite3.Row) -> dict[str, Any]:
    return _row_dict(row)


def _setup_operation_row(row: sqlite3.Row) -> dict[str, Any]:
    data = _row_dict(row)
    data["detail"] = _loads(data.pop("detail_json"))
    return data


def _auth_user_row(row: sqlite3.Row) -> dict[str, Any]:
    data = _row_dict(row)
    data["enabled"] = bool(data["enabled"])
    return data


def _auth_event_row(row: sqlite3.Row) -> dict[str, Any]:
    data = _row_dict(row)
    data["detail"] = _loads(data.pop("detail_json"))
    return data


def _canonical_policy_json(config: dict[str, Any]) -> str:
    if not isinstance(config, dict):
        raise ValueError("policy config must be an object")
    return json.dumps(config, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _policy_release_row(row: sqlite3.Row) -> dict[str, Any]:
    data = _row_dict(row)
    data["config"] = _loads(data.pop("config_json"))
    return data


_AUTH_SECRET_PARTS = ("sessionid", "sessiontoken", "token", "password", "passphrase", "authorization", "secret", "privatepath", "credential", "accesskey", "apikey", "privatekey", "cookie", "bearer")


def _sanitize_auth_detail(value: Any) -> Any:
    if isinstance(value, dict):
        clean = {}
        for key, item in value.items():
            normalized = "".join(character for character in str(key).lower() if character.isalnum())
            if any(part in normalized for part in _AUTH_SECRET_PARTS):
                continue
            clean[str(key)] = _sanitize_auth_detail(item)
        return clean
    if isinstance(value, list):
        return [_sanitize_auth_detail(item) for item in value]
    if isinstance(value, tuple):
        return [_sanitize_auth_detail(item) for item in value]
    return value


def _tool_provenance_drift(previous_result: dict[str, Any], current_result: dict[str, Any]) -> dict[str, Any]:
    previous = _tool_provenance_by_namespace(previous_result)
    current = _tool_provenance_by_namespace(current_result)
    if not previous:
        return {
            "added": [],
            "removed": [],
            "changed": [],
            "changed_count": 0,
            "has_drift": False,
            "baseline_established": bool(current),
        }
    added = sorted(namespace for namespace in current if namespace not in previous)
    removed = sorted(namespace for namespace in previous if namespace not in current)
    changed: list[dict[str, Any]] = []
    for namespace in sorted(set(previous) & set(current)):
        fields = []
        for field in ("description_sha256", "input_schema_sha256"):
            if previous[namespace].get(field) != current[namespace].get(field):
                fields.append(field)
        if fields:
            changed.append({"namespace": namespace, "changed_fields": fields})
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "changed_count": len(changed),
        "has_drift": bool(added or removed or changed),
        "baseline_established": False,
    }


def _tool_provenance_by_namespace(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    traceguard = result.get("traceguard", {}) if isinstance(result, dict) else {}
    provenance = traceguard.get("tool_provenance", []) if isinstance(traceguard, dict) else []
    if not isinstance(provenance, list):
        return {}
    indexed: dict[str, dict[str, Any]] = {}
    for item in provenance:
        if not isinstance(item, dict):
            continue
        namespace = str(item.get("namespace") or "")
        if namespace:
            indexed[namespace] = item
    return indexed
