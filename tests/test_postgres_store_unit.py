import unittest

from traceguard.postgres_store import PostgresAuditStore, StoreError


class FakeCursor:
    def __init__(self, rows=()):
        self.rows = list(rows)
        self.executed = []
        self.close_count = 0
        self.close_error = None

    def execute(self, sql, params=None):
        self.executed.append((sql, params))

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


if __name__ == "__main__":
    unittest.main()
