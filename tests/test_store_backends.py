import inspect
import os
import tempfile
import unittest
from typing import get_type_hints
from pathlib import Path

from traceguard.store import AuditStore
from tests.support.store_contract import StoreContractMixin


class StoreProtocolTests(unittest.TestCase):
    def test_mcp_update_protocol_signature_matches_audit_store(self) -> None:
        from traceguard.store_protocol import MCPConfigStore

        protocol_signature = inspect.signature(MCPConfigStore.update_mcp_server)
        store_signature = inspect.signature(AuditStore.update_mcp_server)
        self.assertEqual(
            [(parameter.name, parameter.kind, parameter.default) for parameter in protocol_signature.parameters.values()],
            [(parameter.name, parameter.kind, parameter.default) for parameter in store_signature.parameters.values()],
        )
        protocol_hints = get_type_hints(MCPConfigStore.update_mcp_server)
        store_hints = get_type_hints(AuditStore.update_mcp_server)
        for parameter in protocol_signature.parameters.values():
            if parameter.name != "self":
                self.assertEqual(protocol_hints[parameter.name], store_hints[parameter.name])

    def test_sqlite_audit_store_implements_public_store_protocol(self) -> None:
        from traceguard.store_protocol import TraceGuardStore

        with tempfile.TemporaryDirectory() as directory:
            store = AuditStore(Path(directory) / "audit.db")
            try:
                self.assertIsInstance(store, TraceGuardStore)
            finally:
                store.close()


class SQLiteStoreContractTests(StoreContractMixin, unittest.TestCase):
    def make_store(self):
        self.directory = tempfile.TemporaryDirectory()
        return AuditStore(Path(self.directory.name) / "audit.db")


@unittest.skipUnless(os.environ.get("TRACEGUARD_POSTGRES_TEST_DSN"), "TRACEGUARD_POSTGRES_TEST_DSN is not set")
class PostgresStoreContractTests(StoreContractMixin, unittest.TestCase):
    def make_store(self):
        from traceguard.postgres_store import PostgresAuditStore
        import uuid

        self.schema = "traceguard_test_" + uuid.uuid4().hex
        dsn = os.environ["TRACEGUARD_POSTGRES_TEST_DSN"]
        store = PostgresAuditStore(dsn, schema=self.schema)
        store.apply_migrations()
        return store

    def close_store(self, store):
        try:
            store.close()
        finally:
            if hasattr(self, "schema"):
                from traceguard.postgres_store import drop_test_schema
                drop_test_schema(os.environ["TRACEGUARD_POSTGRES_TEST_DSN"], self.schema)


if __name__ == "__main__":
    unittest.main()
