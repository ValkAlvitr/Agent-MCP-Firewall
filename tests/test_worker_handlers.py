import tempfile
import unittest
from pathlib import Path

from traceguard.soc_connector import DeliveryResponse
from traceguard.store import AuditStore
from traceguard.worker_handlers import build_qdrant_reconciliation_handler, build_soc_delivery_handler


class WorkerHandlerTests(unittest.TestCase):
    def test_soc_handler_keeps_secret_out_of_job_payload_and_records_delivery(self):
        with tempfile.TemporaryDirectory() as directory:
            store = AuditStore(Path(directory) / "worker.db")
            seen = []
            handler = build_soc_delivery_handler(
                store=store,
                secret_for_connector=lambda connector: "runtime-only-secret",
                sender=lambda payload, signature, key: (seen.append((payload, signature, key)) or DeliveryResponse(200)),
            )
            handler({"payload": {"connector_id": "soc", "event": {"kind": "blocked"}}})
            self.assertEqual(store.get_soc_delivery("soc", seen[0][2])["status"], "delivered")
            self.assertNotIn(b"runtime-only-secret", seen[0][0])
            store.close()

    def test_qdrant_handler_rejects_terminal_ledger(self):
        with tempfile.TemporaryDirectory() as directory:
            store = AuditStore(Path(directory) / "worker.db")
            with self.assertRaisesRegex(ValueError, "not_pending"):
                build_qdrant_reconciliation_handler(store=store, reconcile=lambda ledger: {} )({"payload": {"migration_id": "missing"}})
            store.close()
