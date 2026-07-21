import tempfile
import unittest
from pathlib import Path

from traceguard.store import AuditStore
from tests.support.store_contract import StoreContractMixin


class StoreProtocolTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
