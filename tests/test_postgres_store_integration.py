import os
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4


@unittest.skipUnless(os.environ.get("TRACEGUARD_TEST_POSTGRES_DSN"), "TRACEGUARD_TEST_POSTGRES_DSN is not set")
class PostgresStoreIntegrationTests(unittest.TestCase):
    def test_approval_consumption_has_one_winner(self):
        from traceguard.postgres_store import PostgresAuditStore

        sid = self.store.create_session(kind="integration", name="approval-race")
        aid = self.store.create_pending_approval(session_id=sid, trace_id="trace", tool="fs.read", request={}, guard_response={})
        self.store.decide_pending_approval(aid, "approved", decided_by="reviewer")
        barrier = threading.Barrier(2)
        results = []

        def consume():
            store = PostgresAuditStore(self.dsn, schema=self.schema)
            try:
                barrier.wait(timeout=10)
                results.append(store.consume_pending_approval(aid, session_id=sid))
            finally:
                store.close()

        workers = [threading.Thread(target=consume) for _ in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=20)
        self.assertEqual(sorted(results), [False, True])
        self.assertIsNone(self.store.decide_pending_approval(aid, "approved", decided_by="reviewer"))

    def setUp(self):
        from traceguard.postgres_store import PostgresAuditStore

        self.schema = "traceguard_test_integration_" + uuid4().hex
        self.dsn = os.environ["TRACEGUARD_TEST_POSTGRES_DSN"]
        self.store = PostgresAuditStore(self.dsn, schema=self.schema)
        self.store.apply_migrations()

    def tearDown(self):
        self.store.close()
        from traceguard.postgres_store import drop_test_schema

        drop_test_schema(self.dsn, self.schema)

    def test_unique_user_creation_has_one_winner(self):
        barrier = threading.Barrier(2)
        results = []

        def create():
            from traceguard.postgres_store import PostgresAuditStore

            store = PostgresAuditStore(self.dsn, schema=self.schema)
            try:
                barrier.wait(timeout=10)
                try:
                    results.append(("ok", store.create_user(username="race-user", password="race-password-123")))
                except ValueError:
                    results.append(("duplicate", None))
            finally:
                store.close()

        threads = [threading.Thread(target=create) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)

        self.assertEqual(sorted(result[0] for result in results), ["duplicate", "ok"])
        self.assertEqual(self.store.count_users(), 1)

    def test_restart_preserves_pending_approval_policy_soc_and_qdrant(self):
        session_id = self.store.create_session(kind="integration", name="restart")
        approval_id = self.store.create_pending_approval(
            session_id=session_id, trace_id="trace", tool="fs.read", request={}, guard_response={}
        )
        path = str(Path(self._testMethodName + ".json"))
        version_id = self.store.create_policy_version(path=path, config={"rules": []}, created_by="tester")
        self.store.record_soc_delivery(connector_id="soc", key="restart-key", status="pending", attempts=1)
        record = {
            "migration_id": "restart-migration", "point_id": "point", "point_id_hash": "a",
            "active_collection": "active", "quarantine_collection": "quarantine",
            "original_vector_hash": "b", "original_payload_hash": "c",
            "expected_quarantine_vector_hash": "d", "expected_quarantine_payload_hash": "e",
            "reason": "test", "evidence_hash": "f", "state": "delete_pending",
            "requested_action": "quarantine", "completed_action": "", "review_verified": False,
            "attempts": 0, "last_error_code": "", "created_at": 1.0, "updated_at": 1.0,
        }
        self.store.create_qdrant_recovery_ledger(record)
        self.store.close()

        from traceguard.postgres_store import PostgresAuditStore

        self.store = PostgresAuditStore(self.dsn, schema=self.schema)
        self.assertIsNotNone(self.store.get_pending_approval(approval_id))
        self.assertEqual(self.store.get_policy_version(version_id)["config"], {"rules": []})
        self.assertEqual(self.store.get_soc_delivery("soc", "restart-key")["status"], "pending")
        self.assertEqual(len(self.store.list_pending_qdrant_recovery_ledgers()), 1)
