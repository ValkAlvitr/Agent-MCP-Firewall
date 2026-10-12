import tempfile
import unittest
from pathlib import Path

from traceguard.postgres_store import PostgresAuditStore, StoreError


class FakeCursor:
    def __init__(self, rows=()):
        self.rows = list(rows)
        self.executed = []
        self.rowcount = 1
        self.close_count = 0
        self.close_error = None

    def execute(self, sql, params=None):
        self.executed.append((sql, params))

    def executemany(self, sql, rows):
        for params in rows:
            self.execute(sql, params)

    def fetchall(self):
        return self.rows

    def close(self):
        self.close_count += 1
        if self.close_error is not None:
            raise self.close_error

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FakeConnection:
    def __init__(self, rows=()):
        self.autocommit = None
        self.commit_count = 0
        self.rollback_count = 0
        self.close_count = 0
        self.close_error = None
        self.cursor_obj = FakeCursor(rows)

    def cursor(self):
        return self.cursor_obj

    def commit(self):
        self.commit_count += 1

    def rollback(self):
        self.rollback_count += 1

    def close(self):
        self.close_count += 1
        if self.close_error is not None:
            raise self.close_error


class PostgresStoreUnitTests(unittest.TestCase):
    def test_audit_batch_failure_rolls_back_without_commit(self):
        from traceguard.models import TraceEvent
        connection = FakeConnection()
        store = PostgresAuditStore("dsn", connect=lambda *a, **k: connection)

        def fail_batch(sql, rows):
            self.assertEqual(len(rows), 12)
            raise RuntimeError("synthetic batch failure")

        connection.cursor_obj.execute = fail_batch
        events = [TraceEvent(event_type="decision", trace_id="t", payload={}) for _ in range(2)]
        with self.assertRaises(RuntimeError):
            store.add_events("s", events)
        self.assertEqual(connection.commit_count, 0)
        self.assertEqual(connection.rollback_count, 1)
        self.assertEqual(connection.cursor_obj.close_count, 1)

    def test_gateway_trace_outbox_commits_only_durable_job(self):
        connection = FakeConnection()
        store = PostgresAuditStore("dsn", connect=lambda *a, **k: connection)

        store.create_gateway_trace_outbox(
            "session-1", kind="gateway_http", name="backend", events=[], summary={"decision": "allow"},
        )

        self.assertEqual(connection.commit_count, 1)
        self.assertEqual(len(connection.cursor_obj.executed), 1)
        self.assertIn("worker_jobs", connection.cursor_obj.executed[0][0])
        self.assertNotIn("audit_sessions", connection.cursor_obj.executed[0][0])

    def test_outbox_event_insert_uses_conflict_safe_event_id(self):
        connection = FakeConnection()
        store = PostgresAuditStore("dsn", connect=lambda *a, **k: connection)

        store.insert_outbox_trace_event("session-1", {"id": "event-1", "trace_id": "t", "event_type": "decision", "timestamp": 1.0, "payload": {}})

        self.assertIn("ON CONFLICT (outbox_event_id) WHERE outbox_event_id IS NOT NULL DO NOTHING", connection.cursor_obj.executed[0][0])

    def test_write_outbox_trace_commits_mirror_and_all_events_once(self):
        connection = FakeConnection()
        store = PostgresAuditStore("dsn", connect=lambda *a, **k: connection)

        store.write_outbox_trace(
            "session-1",
            kind="gateway_http",
            name="gateway-backend",
            events=[
                {"id": "event-1", "trace_id": "trace", "event_type": "decision", "timestamp": 1.0, "payload": {}},
                {"id": "event-2", "trace_id": "trace", "event_type": "result", "timestamp": 2.0, "payload": {}},
            ],
        )

        self.assertEqual(connection.commit_count, 1)
        self.assertEqual(len(connection.cursor_obj.executed), 3)
        self.assertIn("ON CONFLICT (id) DO NOTHING", connection.cursor_obj.executed[0][0])
        self.assertTrue(all(
            "ON CONFLICT (outbox_event_id) WHERE outbox_event_id IS NOT NULL DO NOTHING" in sql
            for sql, _params in connection.cursor_obj.executed[1:]
        ))

    def test_write_outbox_traces_batch_commits_all_mirrors_and_events_once(self):
        connection = FakeConnection()
        store = PostgresAuditStore("dsn", connect=lambda *a, **k: connection)

        store.write_outbox_traces_batch([
            {
                "session_id": "session-1",
                "kind": "gateway_http",
                "name": "gateway-backend",
                "events": [
                    {"id": "event-1", "trace_id": "trace-1", "event_type": "decision", "timestamp": 1.0, "payload": {}},
                    {"id": "event-2", "trace_id": "trace-1", "event_type": "result", "timestamp": 2.0, "payload": {}},
                ],
            },
            {
                "session_id": "session-2",
                "kind": "gateway_http",
                "name": "gateway-backend",
                "events": [
                    {"id": "event-3", "trace_id": "trace-2", "event_type": "decision", "timestamp": 3.0, "payload": {}},
                ],
            },
        ])

        executed = connection.cursor_obj.executed
        session_inserts = [(sql, params) for sql, params in executed if "INSERT INTO audit_sessions" in sql]
        event_inserts = [(sql, params) for sql, params in executed if "INSERT INTO audit_events" in sql]
        self.assertEqual(connection.commit_count, 1)
        self.assertEqual(len(session_inserts), 2)
        self.assertEqual(len(event_inserts), 3)
        self.assertTrue(all(
            "ON CONFLICT (id) DO NOTHING" in sql
            for sql, _params in session_inserts
        ))
        self.assertTrue(all(
            "ON CONFLICT (outbox_event_id) WHERE outbox_event_id IS NOT NULL DO NOTHING" in sql
            for sql, _params in event_inserts
        ))

    def test_password_file_is_passed_to_connector_without_modifying_dsn(self):
        connection = FakeConnection()
        calls = []
        with tempfile.TemporaryDirectory() as tmpdir:
            password_file = Path(tmpdir) / "postgres-password"
            password_file.write_text("test-password\n", encoding="utf-8")
            password_file.chmod(0o600)
            PostgresAuditStore(
                "postgresql://service@db/traceguard",
                password_file=str(password_file),
                connect=lambda *args, **kwargs: (calls.append((args, kwargs)) or connection),
            )
        self.assertEqual(calls[0][0], ("postgresql://service@db/traceguard",))
        self.assertEqual(calls[0][1]["password"], "test-password")

    def test_list_mcp_servers_returns_public_rows(self):
        store = PostgresAuditStore.__new__(PostgresAuditStore)
        store._execute = lambda *args, **kwargs: [{
            "id": "server-1", "name": "demo", "config": '{"transport":"stdio","command":"python","args":["-V"],"env":{}}',
            "enabled": True, "last_test_at": None, "last_test_ok": None, "last_test_json": '{}',
        }]

        result = store.list_mcp_servers()

        self.assertEqual(result[0]["transport"], "stdio")
        self.assertNotIn("config", result[0])
        self.assertNotIn("last_test_json", result[0])

    def test_policy_rows_decode_json_config(self):
        store = PostgresAuditStore.__new__(PostgresAuditStore)
        store._execute = lambda *args, **kwargs: {
            "id": "policy-1", "path": "policy.json", "config": '{"rules": []}'
        }

        result = store.get_policy_version("policy-1")

        self.assertEqual(result["config"], {"rules": []})

    def test_get_mcp_server_returns_sqlite_public_row_contract(self):
        store = PostgresAuditStore.__new__(PostgresAuditStore)
        store._execute = lambda *args, **kwargs: {
            "id": "server-1", "name": "demo", "config": {
                "transport": "stdio", "command": "python", "args": ["-V"], "env": {"A": "B"}
            }, "enabled": True, "last_test_at": 12.0, "last_test_ok": True,
            "last_test_json": {"ok": True, "tool_count": 2},
        }

        result = store.get_mcp_server("server-1")

        self.assertEqual(result["last_test"], {"ok": True, "tool_count": 2})
        self.assertEqual(result["args"], ["-V"])
        self.assertEqual(result["env"], {"A": "B"})
        self.assertNotIn("config", result)
        self.assertNotIn("last_test_json", result)

    def test_update_mcp_server_reads_raw_config_before_public_conversion(self):
        store = PostgresAuditStore.__new__(PostgresAuditStore)
        raw = {
            "id": "server-1", "name": "demo", "config": {
                "transport": "stdio", "command": "python", "args": [], "env": {}
            }, "enabled": True, "last_test_at": None, "last_test_ok": None,
            "last_test_json": {},
        }
        responses = iter([raw, 1, raw | {"config": raw["config"] | {"args": ["-V"]}}])
        calls = []

        def execute(*args, **kwargs):
            calls.append((args, kwargs))
            return next(responses)

        store._execute = execute

        result = store.update_mcp_server("server-1", args=["-V"])

        self.assertEqual(result["args"], ["-V"])
        self.assertEqual(result["last_test"], {})
        self.assertNotIn("config", result)
        self.assertEqual(calls[1][1], {})

    def test_connect_factory_receives_bounded_safe_options(self):
        connection = FakeConnection()
        calls = []

        def connect(*args, **kwargs):
            calls.append((args, kwargs))
            return connection

        store = PostgresAuditStore("postgresql://service@db/traceguard", connect=connect)

        self.assertEqual(calls[0], (("postgresql://service@db/traceguard",), {
            "connect_timeout": 10, "application_name": "traceguard"
        }))
        self.assertFalse(connection.autocommit)
        store.close()

    def test_transaction_commits_exactly_once_on_success(self):
        connection = FakeConnection()
        store = PostgresAuditStore("dsn", connect=lambda *a, **k: connection)

        with store.transaction() as cursor:
            cursor.execute("SELECT 1")

        self.assertEqual(connection.commit_count, 1)
        self.assertEqual(connection.rollback_count, 0)
        self.assertEqual(connection.cursor_obj.close_count, 1)

    def test_transaction_rolls_back_and_reraises_on_exception(self):
        connection = FakeConnection()
        store = PostgresAuditStore("dsn", connect=lambda *a, **k: connection)

        with self.assertRaisesRegex(ValueError, "boom"):
            with store.transaction():
                raise ValueError("boom")

        self.assertEqual(connection.commit_count, 0)
        self.assertEqual(connection.rollback_count, 1)
        self.assertEqual(connection.cursor_obj.close_count, 1)

    def test_transaction_cursor_close_failure_does_not_mask_transaction_error(self):
        connection = FakeConnection()
        connection.cursor_obj.close_error = RuntimeError("cursor close failed")
        store = PostgresAuditStore("dsn", connect=lambda *a, **k: connection)

        with self.assertRaisesRegex(ValueError, "boom"):
            with store.transaction():
                raise ValueError("boom")

        self.assertEqual(connection.rollback_count, 1)
        self.assertEqual(connection.cursor_obj.close_count, 1)

    def test_close_failure_preserves_retryable_state(self):
        connection = FakeConnection()
        connection.close_error = RuntimeError("close failed")
        store = PostgresAuditStore("dsn", connect=lambda *a, **k: connection)

        with self.assertRaises(StoreError) as raised:
            store.close()

        self.assertEqual(raised.exception.code, "operation_failed")
        self.assertFalse(store._closed)

        connection.close_error = None
        store.close()

        self.assertTrue(store._closed)
        self.assertEqual(connection.close_count, 2)

    def test_close_is_idempotent(self):
        connection = FakeConnection()
        store = PostgresAuditStore("dsn", connect=lambda *a, **k: connection)

        store.close()
        store.close()

        self.assertEqual(connection.close_count, 1)

    def test_connect_failure_maps_to_safe_store_error(self):
        def connect(*args, **kwargs):
            raise RuntimeError("dsn=postgresql://user:secret@db/app")

        with self.assertRaises(StoreError) as raised:
            PostgresAuditStore("postgresql://user:secret@db/app", connect=connect)

        self.assertEqual(raised.exception.code, "backend_unavailable")
        self.assertNotIn("secret", str(raised.exception))
        self.assertNotIn("postgresql", str(raised.exception))

    def test_migrations_use_transaction_lock(self):
        connection = FakeConnection()
        store = PostgresAuditStore("dsn", connect=lambda *a, **k: connection)

        store.apply_migrations()

        sql = [entry[0] for entry in connection.cursor_obj.executed]
        self.assertIn("SELECT pg_advisory_xact_lock", sql[0])
        self.assertEqual(connection.commit_count, 1)
        self.assertEqual(connection.rollback_count, 0)

    def test_validate_auth_session_returns_identity_and_updates_last_seen(self):
        store = PostgresAuditStore.__new__(PostgresAuditStore)
        updates = []
        store._execute = lambda *args, **kwargs: {
            "session_id": "session-1",
            "user_id": "user-1",
            "expires_at": 200.0,
            "revoked_at": None,
            "username": "developer",
            "role": "developer",
            "enabled": True,
        }
        store.update_auth_session_last_seen = lambda session_id, now=None: updates.append(
            (session_id, now)
        )

        identity = store.validate_auth_session("token", now=100.0)

        self.assertEqual(identity.username, "developer")
        self.assertEqual(updates, [("session-1", 100.0)])


if __name__ == "__main__":
    unittest.main()
