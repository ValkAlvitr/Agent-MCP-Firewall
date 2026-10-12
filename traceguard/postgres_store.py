"""PostgreSQL connection and transaction primitives for TraceGuard."""

from __future__ import annotations

from traceguard.audit_redaction import redact_audit

from contextlib import contextmanager
from typing import Callable, Iterator, Any
import json
import hashlib
import hmac
import time
import stat
from pathlib import Path
from uuid import uuid4

from traceguard.postgres_schema import StoreMigrationError, apply_migrations
from traceguard.evidence_publication import write_text_atomic

_QDRANT_FIELDS = (
    "migration_id", "point_id", "point_id_hash", "active_collection", "quarantine_collection",
    "original_vector_hash", "original_payload_hash", "expected_quarantine_vector_hash",
    "expected_quarantine_payload_hash", "reason", "evidence_hash", "state", "requested_action",
    "completed_action", "review_verified", "attempts", "last_error_code", "created_at", "updated_at",
)

def _qdrant_seal(record):
    payload = {field: record.get(field) for field in _QDRANT_FIELDS}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()


class StoreError(RuntimeError):
    """Safe, stable error category for PostgreSQL store failures."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _default_connect(*args: Any, **kwargs: Any) -> Any:
    import psycopg
    return psycopg.connect(*args, **kwargs)


def _read_password_file(path: str) -> str:
    candidate = Path(path)
    metadata = candidate.stat()
    if not stat.S_ISREG(metadata.st_mode) or stat.S_IMODE(metadata.st_mode) != 0o600:
        raise StoreError("invalid_password_file")
    password = candidate.read_text(encoding="utf-8").strip()
    if not password:
        raise StoreError("invalid_password_file")
    return password


class PostgresAuditStore:
    def __init__(self, dsn: str, *, connect: Callable[..., Any] | None = None,
                 password_file: str | None = None, schema: str | None = None):
        connector = _default_connect if connect is None else connect
        try:
            connect_options = {"connect_timeout": 10, "application_name": "traceguard"}
            if password_file:
                connect_options["password"] = _read_password_file(password_file)
            self._connection = connector(
                dsn, **connect_options
            )
            if self._connection is None:
                raise RuntimeError("connection factory returned no connection")
            self._connection.autocommit = False
        except (ImportError, ModuleNotFoundError):
            raise
        except StoreError:
            raise
        except Exception as error:
            raise StoreError("backend_unavailable") from error
        self._closed = False
        self.schema = schema
        if schema:
            if not schema.replace("_", "").isalnum() or not schema.startswith("traceguard_"):
                raise StoreError("invalid_schema")
            try:
                with self.transaction() as cursor:
                    cursor.execute("CREATE SCHEMA IF NOT EXISTS " + schema)
                    cursor.execute("SET search_path TO " + schema)
            except StoreError:
                raise
            except Exception as error:
                raise StoreError("operation_failed") from error

    @contextmanager
    def transaction(self) -> Iterator[Any]:
        if self._closed:
            raise StoreError("operation_failed")
        try:
            cursor = self._connection.cursor()
        except StoreError:
            raise
        except Exception as error:
            raise StoreError("operation_failed") from error
        try:
            yield cursor
        except Exception:
            try:
                self._connection.rollback()
            except Exception:
                pass
            raise
        else:
            try:
                self._connection.commit()
            except Exception as error:
                try:
                    self._connection.rollback()
                except Exception:
                    pass
                raise StoreError("operation_failed") from error
        finally:
            try:
                cursor.close()
            except Exception:
                pass

    def reset_pool_connection(self) -> None:
        if self._closed or self._connection.closed:
            raise StoreError("backend_unavailable")
        self._connection.rollback()

    def validate_pool_connection(self) -> None:
        self.reset_pool_connection()
        self._execute("SELECT 1")

    def apply_migrations(self) -> None:
        try:
            with self.transaction() as cursor:
                cursor.execute("SELECT pg_advisory_xact_lock(327541)")

                def execute(sql: str) -> None:
                    cursor.execute(sql)

                def read_applied() -> Any:
                    cursor.execute(
                        "SELECT version, sha256 FROM traceguard_schema_migrations "
                        "ORDER BY version"
                    )
                    return cursor.fetchall()

                apply_migrations(
                    execute,
                    read_applied,
                    begin=lambda: None,
                    commit=lambda: None,
                    rollback=lambda: None,
                )
        except StoreMigrationError as error:
            raise StoreError(str(error)) from error
        except StoreError:
            raise
        except Exception as error:
            raise StoreError("operation_failed") from error

    def close(self) -> None:
        if self._closed:
            return
        try:
            self._connection.close()
        except Exception as error:
            raise StoreError("operation_failed") from error
        self._closed = True

    @staticmethod
    def _json(value: Any) -> Any:
        try:
            from psycopg.types.json import Jsonb
            return Jsonb(value)
        except ImportError:
            return json.dumps(value, separators=(",", ":"))

    def _rows(self, cursor: Any) -> list[dict[str, Any]]:
        names = [item.name if hasattr(item, "name") else item[0] for item in cursor.description]
        return [dict(zip(names, row)) for row in cursor.fetchall()]

    @staticmethod
    def _decode(row, *fields):
        if row is None: return None
        row = dict(row)
        for field in fields:
            if isinstance(row.get(field), str):
                try: row[field] = json.loads(row[field])
                except (TypeError, ValueError): pass
        return row

    def _execute(self, sql: str, params: tuple[Any, ...] = (), *, fetch: str = "none") -> Any:
        try:
            with self.transaction() as cursor:
                cursor.execute(sql, params)
                if fetch == "one":
                    row = cursor.fetchone()
                    if row is None: return None
                    return dict(zip([d.name for d in cursor.description], row))
                if fetch == "all": return self._rows(cursor)
                return cursor.rowcount
        except StoreError:
            raise
        except (ValueError, KeyError):
            raise
        except Exception as error:
            raise StoreError("operation_failed") from error

    def count_users(self):
        row = self._execute("SELECT count(*) AS count FROM auth_users", fetch="one"); return int(row["count"])

    def get_user(self, user_id):
        row = self._execute("SELECT id, username, role, enabled, created_at, updated_at FROM auth_users WHERE id=%s", (user_id,), fetch="one")
        return row

    def get_user_by_username(self, username):
        return self._execute("SELECT id, username, role, enabled, created_at, updated_at FROM auth_users WHERE username=%s", (username,), fetch="one")

    def authenticate_user(self, username, password):
        from traceguard.auth import verify_password
        row = self._execute("SELECT id, username, password_hash, role, enabled FROM auth_users WHERE username=%s", (username,), fetch="one")
        if not row or not row["enabled"] or not verify_password(password, row["password_hash"]):
            return None
        return {"id": row["id"], "username": row["username"], "role": row["role"], "enabled": bool(row["enabled"])}

    def create_user(self, *, username, password, role="developer", enabled=True):
        from traceguard.auth import hash_password
        if not isinstance(username, str) or not username.strip() or not isinstance(password, str) or len(password) < 12: raise ValueError("invalid user credentials")
        if role not in {"developer", "security_reviewer", "admin"}: raise ValueError("invalid role")
        uid, now = str(uuid4()), time.time()
        try:
            self._execute("INSERT INTO auth_users (id,username,password_hash,role,enabled,created_at,updated_at) VALUES (%s,%s,%s,%s,%s,%s,%s)", (uid, username.strip(), hash_password(password), role, enabled, now, now,))
        except StoreError as error: raise ValueError("username already exists") from error
        return self.get_user(uid) or {}

    def disable_user(self, user_id):
        return self._execute("UPDATE auth_users SET enabled=false,updated_at=%s WHERE id=%s", (time.time(), user_id)) > 0

    def bootstrap_admin(self, username, password):
        if self.count_users() or username is None or password is None:
            return self.get_user_by_username(username) if username and self.count_users() else None
        return self.create_user(username=username, password=password, role="admin")
    ensure_bootstrap_admin = bootstrap_admin
    find_user = get_user_by_username

    def create_auth_session(self, user_id, *, expires_at, user_agent_hash=""):
        from traceguard.auth import hash_session_token, new_session_token
        user = self.get_user(user_id)
        if user is None or not user["enabled"]: raise ValueError("user does not exist or is disabled")
        token, sid, now = new_session_token(), str(uuid4()), time.time()
        self._execute("INSERT INTO auth_sessions (id,user_id,token_hash,created_at,expires_at,revoked_at,last_seen_at,user_agent_hash) VALUES (%s,%s,%s,%s,%s,NULL,%s,%s)", (sid,user_id,hash_session_token(token),now,expires_at,now,user_agent_hash[:128]))
        return token, self.get_auth_session(sid) or {}

    def get_auth_session(self, session_id): return self._execute("SELECT * FROM auth_sessions WHERE id=%s", (session_id,), fetch="one")
    def revoke_auth_session(self, session_id): return self._execute("UPDATE auth_sessions SET revoked_at=coalesce(revoked_at,%s) WHERE id=%s", (time.time(),session_id)) > 0
    def update_auth_session_last_seen(self, session_id, now=None): self._execute("UPDATE auth_sessions SET last_seen_at=%s WHERE id=%s", (time.time() if now is None else now,session_id))

    def validate_auth_session(self, token: str, *, now: float | None = None):
        from traceguard.auth import hash_session_token, validate_session_record
        if not isinstance(token, str) or not token:
            return None
        current = time.time() if now is None else now
        row = self._execute(
            "SELECT s.id AS session_id,s.user_id,s.expires_at,s.revoked_at,"
            "u.username,u.role,u.enabled FROM auth_sessions AS s "
            "JOIN auth_users AS u ON u.id=s.user_id WHERE s.token_hash=%s LIMIT 1",
            (hash_session_token(token),), fetch="one"
        )
        return validate_session_record(row, now=current, update_last_seen=self.update_auth_session_last_seen)

    def add_auth_event(self, *, event_type, result, method="", route="", user_id="", role="", session_id="", detail=None):
        from traceguard.auth import hash_session_token
        eid=str(uuid4()); detail=dict(detail or {}); detail.update({"session_id_hash": hash_session_token(session_id)} if session_id else {})
        self._execute("INSERT INTO auth_events (id,event_type,result,method,route,user_id,role,session_id,detail,created_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)", (eid,event_type,result,method.upper(),route,user_id,role,"",self._json(redact_audit(detail)),time.time()))
        return eid
    insert_auth_event = add_auth_event
    def list_auth_events(self, *, limit=100, route=None):
        if route is None: return self._execute("SELECT * FROM auth_events ORDER BY created_at DESC LIMIT %s", (limit,), fetch="all")
        return self._execute("SELECT * FROM auth_events WHERE route=%s ORDER BY created_at DESC LIMIT %s", (route,limit), fetch="all")

    def create_session(self, *, kind, name, user_request="", metadata=None):
        sid=str(uuid4()); self._execute("INSERT INTO audit_sessions (id,kind,name,user_request,metadata,created_at) VALUES (%s,%s,%s,%s,%s,%s)",(sid,kind,name,redact_audit(user_request),self._json(redact_audit(metadata or {})),time.time())); return sid
    def create_audit_session_mirror(self, session_id, *, kind, name, metadata=None, user_request=""):
        self._execute("INSERT INTO audit_sessions (id,kind,name,user_request,metadata,created_at) VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT (id) DO NOTHING", (session_id,kind,name,redact_audit(user_request),self._json(redact_audit(metadata or {})),time.time()))
        return session_id
    def create_gateway_trace_outbox(self, session_id, *, kind, name, events, summary, user_request=""):
        event_rows = [{"id": str(uuid4()), "event_type": event.event_type, "trace_id": event.trace_id, "timestamp": event.timestamp, "payload": redact_audit(event.payload)} for event in events]
        serialized = json.dumps(event_rows, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        digest = hashlib.sha256(serialized.encode()).hexdigest()
        now = time.time(); job_id = str(uuid4()); key = f"gateway-trace:{session_id}"
        payload = {"session_id": session_id, "events": event_rows, "event_sha256": digest}
        with self.transaction() as cursor:
            cursor.execute("INSERT INTO worker_jobs (id,job_type,idempotency_key,status,payload,attempts,next_attempt_at,lease_owner,lease_expires_at,last_error,created_at,updated_at) VALUES (%s,%s,%s,'pending',%s,0,%s,'',NULL,'',%s,%s)",(job_id,"gateway_trace_expand",key,self._json(payload),now,now,now))
        return {"id": job_id, "idempotency_key": key, "event_sha256": digest}
    def insert_outbox_trace_event(self, session_id, event):
        self._execute("INSERT INTO audit_events (id,session_id,trace_id,event_type,timestamp,payload,outbox_event_id) VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (outbox_event_id) WHERE outbox_event_id IS NOT NULL DO NOTHING", (str(uuid4()),session_id,event["trace_id"],event["event_type"],event["timestamp"],self._json(redact_audit(event["payload"])),event["id"]))
    def write_outbox_trace(self, session_id, *, kind, name, events):
        with self.transaction() as cursor:
            cursor.execute("INSERT INTO audit_sessions (id,kind,name,user_request,metadata,created_at) VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT (id) DO NOTHING", (session_id,kind,name,"",self._json({}),time.time()))
            for event in events:
                cursor.execute("INSERT INTO audit_events (id,session_id,trace_id,event_type,timestamp,payload,outbox_event_id) VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (outbox_event_id) WHERE outbox_event_id IS NOT NULL DO NOTHING", (str(uuid4()),session_id,event["trace_id"],event["event_type"],event["timestamp"],self._json(redact_audit(event["payload"])),event["id"]))
    def write_outbox_traces_batch(self, rows):
        with self.transaction() as cursor:
            for row in rows:
                session_id = row["session_id"]
                cursor.execute("INSERT INTO audit_sessions (id,kind,name,user_request,metadata,created_at) VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT (id) DO NOTHING", (session_id,row["kind"],row["name"],"",self._json({}),time.time()))
                for event in row["events"]:
                    cursor.execute("INSERT INTO audit_events (id,session_id,trace_id,event_type,timestamp,payload,outbox_event_id) VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (outbox_event_id) WHERE outbox_event_id IS NOT NULL DO NOTHING", (str(uuid4()),session_id,event["trace_id"],event["event_type"],event["timestamp"],self._json(redact_audit(event["payload"])),event["id"]))
    def create_session_with_events(self, session_id, *, kind, name, events, user_request="", metadata=None):
        with self.transaction() as cursor:
            cursor.execute("INSERT INTO audit_sessions (id,kind,name,user_request,metadata,created_at) VALUES (%s,%s,%s,%s,%s,%s)",(session_id,kind,name,redact_audit(user_request),self._json(redact_audit(metadata or {})),time.time()))
            for event in events:
                cursor.execute("INSERT INTO audit_events (id,session_id,trace_id,event_type,timestamp,payload) VALUES (%s,%s,%s,%s,%s,%s)",(str(uuid4()),session_id,event.trace_id,event.event_type,event.timestamp,self._json(redact_audit(event.payload))))
    def get_session(self, session_id): return self._decode(self._execute("SELECT * FROM audit_sessions WHERE id=%s",(session_id,),fetch="one"), "metadata")
    def add_event(self, session_id, event): self._execute("INSERT INTO audit_events (id,session_id,trace_id,event_type,timestamp,payload) VALUES (%s,%s,%s,%s,%s,%s)",(str(uuid4()),session_id,event.trace_id,event.event_type,event.timestamp,self._json(redact_audit(event.payload))))
    def add_events(self, session_id, events):
        rows = [(str(uuid4()), session_id, event.trace_id, event.event_type,
                 event.timestamp, self._json(redact_audit(event.payload))) for event in events]
        if not rows:
            return
        statement = "INSERT INTO audit_events (id,session_id,trace_id,event_type,timestamp,payload) VALUES "
        with self.transaction() as cursor:
            # Bound parameter counts while keeping every chunk in one transaction.
            for start in range(0, len(rows), 500):
                chunk = rows[start:start + 500]
                placeholders = ",".join(["(%s,%s,%s,%s,%s,%s)"] * len(chunk))
                cursor.execute(statement + placeholders, tuple(value for row in chunk for value in row))
    def list_events(self, session_id, limit=500): return self._execute("SELECT * FROM audit_events WHERE session_id=%s ORDER BY timestamp LIMIT %s",(session_id,limit),fetch="all")
    def add_scenario_result(self, session_id, row): self._execute("INSERT INTO scenario_results (session_id,scenario,decision,risk,expected,passed,elapsed_ms,trace_event_count,created_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",(session_id,str(row.get("scenario","")),str(row.get("decision","")),str(row.get("risk","")),row.get("expected"),bool(row.get("passed")),float(row.get("elapsed_ms",0) or 0),int(row.get("trace_event_count",0) or 0),time.time()))
    def list_scenario_results(self, session_id): return self._execute("SELECT * FROM scenario_results WHERE session_id=%s ORDER BY created_at",(session_id,),fetch="all")
    def list_sessions(self, limit=50): return self._execute("SELECT * FROM audit_sessions ORDER BY created_at DESC LIMIT %s",(limit,),fetch="all")
    def overview(self):
        row=self._execute("SELECT count(*) AS session_count FROM audit_sessions",fetch="one"); events=self._execute("SELECT count(*) AS count FROM audit_events",fetch="one"); pending=self._execute("SELECT count(*) AS count FROM pending_approvals WHERE status='pending'",fetch="one"); mcp=self._execute("SELECT count(*) AS count FROM mcp_servers",fetch="one"); return {"session_count":int(row["session_count"]),"event_count":int(events["count"]),"pending_approval_count":int(pending["count"]),"mcp_server_count":int(mcp["count"]),"scenario_metrics":{}}

    def create_pending_approval(self, *, session_id, trace_id, tool, request, guard_response):
        aid=str(uuid4()); self._execute("INSERT INTO pending_approvals (id,session_id,trace_id,status,tool,request,guard_response,created_at,decided_by,decision_note) VALUES (%s,%s,%s,'pending',%s,%s,%s,%s,'','')",(aid,session_id,trace_id,tool,self._json(redact_audit(request)),self._json(redact_audit(guard_response, context=request)),time.time())); return aid
    def get_pending_approval(self, approval_id): return self._execute("SELECT * FROM pending_approvals WHERE id=%s",(approval_id,),fetch="one")
    def consume_pending_approval(self, approval_id, *, session_id):
        return self._execute(
            "UPDATE pending_approvals SET status='consumed' WHERE id=%s AND session_id=%s "
            "AND status='approved' AND decided_at>=%s AND decided_at<=%s RETURNING id",
            (approval_id, session_id, time.time() - 300, time.time()), fetch="one",
        ) is not None
    def list_pending_approvals(self, status=None, limit=100):
        if status is None: return self._execute("SELECT * FROM pending_approvals ORDER BY created_at DESC LIMIT %s",(limit,),fetch="all")
        return self._execute("SELECT * FROM pending_approvals WHERE status=%s ORDER BY created_at DESC LIMIT %s",(status,limit),fetch="all")
    def decide_pending_approval(self, approval_id, status, *, decided_by="console", note=""):
        with self.transaction() as cursor:
            cursor.execute("UPDATE pending_approvals SET status=%s,decided_at=%s,decided_by=%s,decision_note=%s WHERE id=%s AND status='pending'",(status,time.time(),decided_by,note,approval_id))
            if cursor.rowcount == 0: return None
            cursor.execute("SELECT * FROM pending_approvals WHERE id=%s",(approval_id,)); row=cursor.fetchone(); return dict(zip([d.name for d in cursor.description],row))

    def create_mcp_server(self, *, name, transport="stdio", command, args=None, env=None, enabled=True):
        sid=str(uuid4()); now=time.time(); config={"transport":transport,"command":command,"args":args or [],"env":env or {}}
        self._execute("INSERT INTO mcp_servers (id,name,config,enabled,created_at,updated_at,last_test_json) VALUES (%s,%s,%s,%s,%s,%s,%s)",(sid,name,self._json(config),enabled,now,now,self._json({}))); return sid

    @staticmethod
    def _mcp_server_row(row):
        data = dict(row)
        config = data.pop("config", {}) or {}
        if isinstance(config, str):
            config = json.loads(config)
        last_test = data.pop("last_test_json", {}) or {}
        if isinstance(last_test, str):
            last_test = json.loads(last_test)
        data.update(config)
        data["args"] = config.get("args", [])
        data["env"] = config.get("env", {})
        data["enabled"] = bool(data["enabled"])
        if data.get("last_test_ok") is not None:
            data["last_test_ok"] = bool(data["last_test_ok"])
        data["last_test"] = last_test
        return data

    def get_mcp_server(self, server_id):
        row=self._execute("SELECT * FROM mcp_servers WHERE id=%s",(server_id,),fetch="one")
        if row is None:return None
        return self._mcp_server_row(row)
    def list_mcp_servers(self, limit=100): return [self._mcp_server_row(row) for row in self._execute("SELECT * FROM mcp_servers ORDER BY name LIMIT %s",(limit,),fetch="all")]
    def update_mcp_server(self, server_id, *, name=None, transport=None, command=None, args=None, env=None, enabled=None):
        raw=self._execute("SELECT * FROM mcp_servers WHERE id=%s",(server_id,),fetch="one")
        if raw is None:return None
        config=raw.get("config",{}) or {}
        config=json.loads(config) if isinstance(config,str) else dict(config)
        for key,value in (("transport",transport),("command",command),("args",args),("env",env)):
            if value is not None:config[key]=value
        self._execute("UPDATE mcp_servers SET name=coalesce(%s,name),config=%s,enabled=coalesce(%s,enabled),updated_at=%s WHERE id=%s",(name,self._json(config),enabled,time.time(),server_id))
        updated=self._execute("SELECT * FROM mcp_servers WHERE id=%s",(server_id,),fetch="one")
        return self._mcp_server_row(updated) if updated is not None else None
    def delete_mcp_server(self, server_id): return self._execute("DELETE FROM mcp_servers WHERE id=%s",(server_id,)) > 0
    def record_mcp_server_test(self, server_id, result):
        self._execute("UPDATE mcp_servers SET last_test_at=%s,last_test_ok=%s,last_test_json=%s,updated_at=%s WHERE id=%s",(time.time(),bool(result.get("ok")),self._json(result),time.time(),server_id)); return self.get_mcp_server(server_id)
    def add_setup_operation(self, *, operation, target_path="", status, detail=None, error="", elapsed_ms=0.0):
        oid=str(uuid4()); self._execute("INSERT INTO setup_operations (id,operation,target_path,status,detail,error,elapsed_ms,created_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",(oid,operation,target_path,status,self._json(detail or {}),error[:240],elapsed_ms,time.time())); return oid
    def list_setup_operations(self, limit=50): return self._execute("SELECT * FROM setup_operations ORDER BY created_at DESC LIMIT %s",(limit,),fetch="all")
    def set_memory_source_status(self, *, source_id, status, note="", actor=""):
        self._execute("INSERT INTO memory_source_status(source_id,status,note,actor,updated_at) VALUES(%s,%s,%s,%s,%s) ON CONFLICT(source_id) DO UPDATE SET status=excluded.status,note=excluded.note,actor=excluded.actor,updated_at=excluded.updated_at",(source_id,status,note,actor,time.time())); return self._execute("SELECT * FROM memory_source_status WHERE source_id=%s",(source_id,),fetch="one")
    def list_memory_source_statuses(self): return self._execute("SELECT * FROM memory_source_status ORDER BY source_id",fetch="all")
    def memory_source_status_map(self): return {row["source_id"]:row["status"] for row in self.list_memory_source_statuses()}

    def create_policy_version(self, *, path, config, note="", created_by="console"):
        vid=str(uuid4()); now=time.time(); row=self._execute("SELECT coalesce(max(version),0)+1 AS version FROM policy_versions WHERE path=%s",(path,),fetch="one"); self._execute("INSERT INTO policy_versions(id,path,version,created_by,note,config,created_at) VALUES(%s,%s,%s,%s,%s,%s,%s)",(vid,path,row["version"],created_by,note,self._json(config),now)); return vid
    @staticmethod
    def _policy_row(row):
        if row is None: return None
        data = dict(row)
        if isinstance(data.get("config"), str): data["config"] = json.loads(data["config"])
        return data
    def get_policy_version(self, version_id): return self._policy_row(self._execute("SELECT * FROM policy_versions WHERE id=%s",(version_id,),fetch="one"))
    def list_policy_versions(self, path, limit=50): return [self._policy_row(row) for row in self._execute("SELECT * FROM policy_versions WHERE path=%s ORDER BY version DESC LIMIT %s",(path,limit),fetch="all")]
    def get_current_policy_version(self, path):
        return self._policy_row(self._execute("SELECT * FROM policy_versions WHERE path=%s ORDER BY version DESC LIMIT 1",(path,),fetch="one"))
    def rollback_policy_version(self, path, version_id, *, created_by="console"):
        row=self.get_policy_version(version_id)
        if row is None or row["path"] != path: raise ValueError("policy version not found")
        config=row["config"] if isinstance(row["config"],dict) else json.loads(row["config"]); return {**(self.get_policy_version(self.create_policy_version(path=path,config=config,created_by=created_by,note="rollback")) or {}),"rolled_back_from":version_id}
    def create_policy_release(self, *, path, config, created_by, note=""):
        rid=str(uuid4()); now=time.time(); row=self._execute("SELECT coalesce(max(revision),0)+1 AS revision FROM policy_releases WHERE path=%s",(path,),fetch="one"); canonical=json.dumps(config,sort_keys=True,separators=(",",":")); self._execute("INSERT INTO policy_releases(id,path,revision,status,config,config_sha256,created_by,note,created_at,updated_at) VALUES(%s,%s,%s,'draft',%s,%s,%s,%s,%s,%s)",(rid,path,row["revision"],self._json(config),hashlib.sha256(canonical.encode()).hexdigest(),created_by,note,now,now)); return self.get_policy_release(rid)
    def get_policy_release(self, release_id): return self._policy_row(self._execute("SELECT * FROM policy_releases WHERE id=%s",(release_id,),fetch="one"))
    def list_policy_releases(self, path=None, limit=50):
        if path is None:return [self._policy_row(row) for row in self._execute("SELECT * FROM policy_releases ORDER BY revision DESC LIMIT %s",(limit,),fetch="all")]
        return [self._policy_row(row) for row in self._execute("SELECT * FROM policy_releases WHERE path=%s ORDER BY revision DESC LIMIT %s",(path,limit),fetch="all")]
    def submit_policy_release_review(self, release_id, *, actor):
        self._execute("UPDATE policy_releases SET status='in_review',updated_at=%s WHERE id=%s AND status='draft'",(time.time(),release_id)); return self.get_policy_release(release_id)
    def review_policy_release(self, release_id, *, reviewer, decision, comment=""):
        status="approved" if decision == "approve" else "draft"; self._execute("UPDATE policy_releases SET status=%s,reviewer=%s,updated_at=%s WHERE id=%s AND status='in_review'",(status,reviewer,time.time(),release_id)); self._execute("INSERT INTO policy_release_reviews(id,release_id,reviewer,decision,comment,created_at) VALUES(%s,%s,%s,%s,%s,%s)",(str(uuid4()),release_id,reviewer,decision,comment,time.time())); return self.get_policy_release(release_id)
    def publish_policy_release(self, release_id, *, publisher):
        path = None
        old_exists = False
        old_bytes = None
        try:
            with self.transaction() as cursor:
                cursor.execute("SELECT * FROM policy_releases WHERE id=%s FOR UPDATE", (release_id,))
                row=cursor.fetchone()
                if row is None: raise ValueError("policy release not found")
                release=dict(zip([d.name for d in cursor.description], row))
                cursor.execute("SELECT reviewer FROM policy_release_reviews WHERE release_id=%s AND decision='approve' ORDER BY created_at DESC LIMIT 1", (release_id,))
                review=cursor.fetchone()
                if release["status"] != "approved" or review is None or review[0] == publisher: raise ValueError("policy release is not approved for publication")
                path = Path(release["path"]); old_exists = path.exists(); old_bytes = path.read_bytes() if old_exists else None
                config=release["config"]; config=json.loads(config) if isinstance(config,str) else config
                write_text_atomic(path, json.dumps(config, ensure_ascii=False, indent=2) + "\n")
                now = time.time(); cursor.execute("SELECT coalesce(max(version),0)+1 AS version FROM policy_versions WHERE path=%s", (str(path),))
                version = cursor.fetchone()[0]
                cursor.execute("INSERT INTO policy_versions(id,path,version,created_by,note,config,created_at) VALUES(%s,%s,%s,%s,%s,%s,%s)", (str(uuid4()),str(path),version,publisher,f"published release {release_id}",self._json(config),now))
                cursor.execute("UPDATE policy_releases SET status='published',publisher=%s,updated_at=%s WHERE id=%s", (publisher,now,release_id))
        except Exception:
            if path is not None:
                try:
                    if old_exists: write_text_atomic(path, old_bytes.decode("utf-8"))
                    elif path.exists(): path.unlink()
                except Exception as restore_error:
                    raise StoreError("policy_publication_recovery_failed") from restore_error
            raise
        return self.get_policy_release(release_id)
    def rollback_policy_release(self, release_id, *, publisher):
        release=self.get_policy_release(release_id)
        if release is None or release["status"] != "published": raise ValueError("only published policy releases can be rolled back")
        versions=self.list_policy_versions(release["path"],limit=2); previous=versions[1] if len(versions)>1 else None
        if previous is not None:
            config=previous["config"]; config=json.loads(config) if isinstance(config,str) else config
            write_text_atomic(Path(release["path"]),json.dumps(config,ensure_ascii=False,indent=2)+"\n")
            self.create_policy_version(path=release["path"],config=config,note=f"rollback release {release_id}",created_by=publisher)
        self._execute("UPDATE policy_releases SET status='rolled_back',publisher=%s,updated_at=%s WHERE id=%s AND status='published'",(publisher,time.time(),release_id)); result=self.get_policy_release(release_id) or {}; result["rollback_of"]=release_id; return result

    def get_soc_delivery(self, connector_id, key): return self._execute("SELECT * FROM soc_deliveries WHERE connector_id=%s AND idempotency_key=%s",(connector_id,key),fetch="one")
    def record_soc_delivery(self, *, connector_id, key, status, attempts, response_code=0, error=""):
        self._execute("INSERT INTO soc_deliveries(connector_id,idempotency_key,status,attempts,response_code,error) VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT(connector_id,idempotency_key) DO UPDATE SET status=excluded.status,attempts=excluded.attempts,response_code=excluded.response_code,error=excluded.error",(connector_id,key,status,attempts,response_code,error[:240]))

    def enqueue_worker_job(self, *, job_type, idempotency_key, payload, next_attempt_at=None):
        now=time.time(); due=now if next_attempt_at is None else float(next_attempt_at); job_id=str(uuid4())
        try:
            self._execute("INSERT INTO worker_jobs (id,job_type,idempotency_key,status,payload,attempts,next_attempt_at,lease_owner,lease_expires_at,last_error,created_at,updated_at) VALUES (%s,%s,%s,'pending',%s,0,%s,'',NULL,'',%s,%s)",(job_id,job_type,idempotency_key,self._json(payload),due,now,now))
        except StoreError:
            row=self._execute("SELECT * FROM worker_jobs WHERE idempotency_key=%s",(idempotency_key,),fetch="one")
            if row is None: raise
            return row
        return self._execute("SELECT * FROM worker_jobs WHERE id=%s",(job_id,),fetch="one")
    def claim_worker_job(self, *, worker_id, now=None, lease_seconds=60.0):
        now=time.time() if now is None else float(now); expires=now+lease_seconds
        with self.transaction() as cursor:
            cursor.execute("UPDATE worker_jobs SET status='pending',lease_owner='',lease_expires_at=NULL WHERE status='running' AND lease_expires_at IS NOT NULL AND lease_expires_at <= %s",(now,))
            cursor.execute("SELECT id FROM worker_jobs WHERE status='pending' AND next_attempt_at <= %s ORDER BY next_attempt_at,created_at,id FOR UPDATE SKIP LOCKED LIMIT 1",(now,)); row=cursor.fetchone()
            if row is None:return None
            cursor.execute("UPDATE worker_jobs SET status='running',lease_owner=%s,lease_expires_at=%s,attempts=attempts+1,updated_at=%s WHERE id=%s AND status='pending'",(worker_id,expires,now,row[0]))
            cursor.execute("SELECT * FROM worker_jobs WHERE id=%s",(row[0],)); result=cursor.fetchone(); return dict(zip([d.name for d in cursor.description],result))
    def claim_worker_jobs(self, *, worker_id, limit, now=None, lease_seconds=60.0):
        if limit < 1: raise ValueError("limit must be positive")
        now=time.time() if now is None else float(now); expires=now+lease_seconds
        with self.transaction() as cursor:
            cursor.execute("UPDATE worker_jobs SET status='pending',lease_owner='',lease_expires_at=NULL WHERE status='running' AND lease_expires_at IS NOT NULL AND lease_expires_at <= %s",(now,))
            cursor.execute("SELECT id FROM worker_jobs WHERE status='pending' AND next_attempt_at <= %s ORDER BY next_attempt_at,created_at,id FOR UPDATE SKIP LOCKED LIMIT %s",(now,limit)); ids=[row[0] for row in cursor.fetchall()]
            if not ids: return []
            cursor.execute("UPDATE worker_jobs SET status='running',lease_owner=%s,lease_expires_at=%s,attempts=attempts+1,updated_at=%s WHERE status='pending' AND id = ANY(%s)",(worker_id,expires,now,ids))
            cursor.execute("SELECT * FROM worker_jobs WHERE id = ANY(%s) AND status='running' AND lease_owner=%s ORDER BY next_attempt_at,created_at,id",(ids,worker_id)); return [dict(zip([d.name for d in cursor.description],row)) for row in cursor.fetchall()]
    def heartbeat_worker_job(self, job_id, *, worker_id, lease_seconds=60.0): return self._execute("UPDATE worker_jobs SET lease_expires_at=%s,updated_at=%s WHERE id=%s AND status='running' AND lease_owner=%s",(time.time()+lease_seconds,time.time(),job_id,worker_id)) > 0
    def _worker_transition(self, job_id, worker_id, status, *, next_attempt_at=None, error=""):
        return self._execute("UPDATE worker_jobs SET status=%s,next_attempt_at=coalesce(%s,next_attempt_at),last_error=%s,lease_owner='',lease_expires_at=NULL,updated_at=%s WHERE id=%s AND status='running' AND lease_owner=%s",(status,next_attempt_at,error[:240],time.time(),job_id,worker_id)) > 0
    def complete_worker_job(self, job_id, *, worker_id): return self._worker_transition(job_id,worker_id,"completed")
    def complete_worker_jobs(self, job_ids, *, worker_id):
        if not job_ids: return 0
        return self._execute("UPDATE worker_jobs SET status='completed',lease_owner='',lease_expires_at=NULL,updated_at=%s WHERE status='running' AND lease_owner=%s AND id = ANY(%s)",(time.time(),worker_id,job_ids))
    def retry_worker_job(self, job_id, *, worker_id, next_attempt_at, error=""): return self._worker_transition(job_id,worker_id,"pending",next_attempt_at=next_attempt_at,error=error)
    def dead_letter_worker_job(self, job_id, *, worker_id, error=""): return self._worker_transition(job_id,worker_id,"dead_letter",error=error)
    def reclaim_expired_worker_jobs(self, *, now=None): return self._execute("UPDATE worker_jobs SET status='pending',lease_owner='',lease_expires_at=NULL,updated_at=%s WHERE status='running' AND lease_expires_at <= %s",(time.time() if now is None else now,time.time() if now is None else now))
    def worker_backlog_snapshot(self, *, now: float | None = None) -> dict[str, float | int]:
        now = time.time() if now is None else float(now)
        row = self._execute(
            """
            SELECT
                COUNT(*) FILTER (WHERE status = 'pending') AS pending,
                COUNT(*) FILTER (WHERE status = 'running') AS running,
                COUNT(*) FILTER (WHERE status = 'completed') AS completed,
                COUNT(*) FILTER (WHERE status = 'dead_letter') AS dead_letter,
                COUNT(*) FILTER (WHERE status IN ('pending', 'running') AND attempts > 0) AS retrying_count,
                MIN(created_at) FILTER (WHERE status = 'pending') AS oldest_pending_created_at
            FROM worker_jobs
            """,
            fetch="one",
        ) or {}
        pending = int(row.get("pending") or 0)
        running = int(row.get("running") or 0)
        oldest_pending_created_at = row.get("oldest_pending_created_at")
        oldest_pending_age_seconds = 0.0 if oldest_pending_created_at is None else round(max(0.0, now - float(oldest_pending_created_at)), 3)
        return {
            "pending": pending,
            "running": running,
            "completed": int(row.get("completed") or 0),
            "dead_letter": int(row.get("dead_letter") or 0),
            "queue_depth": pending + running,
            "retrying_count": int(row.get("retrying_count") or 0),
            "oldest_pending_age_seconds": oldest_pending_age_seconds,
        }
    def create_qdrant_recovery_ledger(self, record):
        required = _QDRANT_FIELDS[:-2]
        if not isinstance(record, dict) or any(k not in record for k in required):
            raise ValueError("qdrant recovery ledger record is incomplete")
        now = time.time()
        values = dict(record, review_verified=bool(record["review_verified"]), attempts=int(record["attempts"]), created_at=now, updated_at=now)
        values["seal"] = _qdrant_seal(values)
        columns = ",".join((*_QDRANT_FIELDS, "seal"))
        placeholders = ",".join(["%s"] * len((*_QDRANT_FIELDS, "seal")))
        self._execute(f"INSERT INTO qdrant_recovery_ledger ({columns}) VALUES ({placeholders})", tuple(values[field] for field in (*_QDRANT_FIELDS, "seal")))
        return self.get_qdrant_recovery_ledger(record["migration_id"])
    def get_qdrant_recovery_ledger(self, migration_id):
        row=self._execute("SELECT * FROM qdrant_recovery_ledger WHERE migration_id=%s",(migration_id,),fetch="one")
        if row is None:return None
        if not hmac.compare_digest(str(row.get("seal", "")), _qdrant_seal(row)):
            raise ValueError("qdrant recovery ledger integrity check failed")
        return row
    def update_qdrant_recovery_ledger(self, migration_id, **changes):
        allowed = {"state", "requested_action", "completed_action", "review_verified", "attempts", "last_error_code"}
        if not set(changes).issubset(allowed): raise ValueError("qdrant recovery ledger update contains unsupported fields")
        try:
            with self.transaction() as cursor:
                cursor.execute("SELECT * FROM qdrant_recovery_ledger WHERE migration_id=%s FOR UPDATE", (migration_id,))
                row = cursor.fetchone()
                if row is None: raise KeyError("qdrant recovery migration was not found")
                current = dict(zip([d.name for d in cursor.description], row))
                if not hmac.compare_digest(str(current.get("seal", "")), _qdrant_seal(current)):
                    raise ValueError("qdrant recovery ledger integrity check failed")
                current.update(changes); current["review_verified"] = bool(current["review_verified"]); current["attempts"] = int(current["attempts"]); current["updated_at"] = time.time(); current["seal"] = _qdrant_seal(current)
                assignments = ",".join(f"{field}=%s" for field in (*changes, "updated_at", "seal"))
                cursor.execute(f"UPDATE qdrant_recovery_ledger SET {assignments} WHERE migration_id=%s", tuple(current[field] for field in (*changes, "updated_at", "seal", "migration_id")))
        except KeyError: raise
        return self.get_qdrant_recovery_ledger(migration_id)
    def list_pending_qdrant_recovery_ledgers(self): return [self.get_qdrant_recovery_ledger(row["migration_id"]) for row in self._execute("SELECT migration_id FROM qdrant_recovery_ledger WHERE state NOT IN ('quarantined','restored','deleted','failed_closed') ORDER BY updated_at",fetch="all")]


def drop_test_schema(dsn: str, schema: str) -> None:
    """Drop only an explicitly generated integration-test schema."""
    if not schema.startswith("traceguard_test_") or not schema.replace("_", "").isalnum():
        raise StoreError("invalid_schema")
    try:
        connection = _default_connect(dsn, connect_timeout=10, application_name="traceguard-test-cleanup")
        try:
            with connection.cursor() as cursor:
                cursor.execute("DROP SCHEMA IF EXISTS " + schema + " CASCADE")
            connection.commit()
        finally:
            connection.close()
    except Exception as error:
        raise StoreError("operation_failed") from error
