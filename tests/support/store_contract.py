"""Backend-neutral behavioral contracts for durable Store implementations."""

import tempfile
from pathlib import Path

from traceguard.models import TraceEvent


class StoreContractMixin:
    """Shared contract cases; concrete runners provide ``make_store``."""

    def make_store(self):  # pragma: no cover - supplied by backend test classes
        raise NotImplementedError

    def close_store(self, store):
        try:
            store.close()
        finally:
            directory = getattr(self, "directory", None)
            if directory is not None:
                directory.cleanup()

    def test_auth_and_session_persistence(self):
        store = self.make_store()
        try:
            self.assertEqual(store.count_users(), 0)
            user = store.create_user(username="contract", password="a" * 12)
            self.assertEqual(store.get_user(user["id"])["username"], "contract")
            self.assertEqual(store.get_user_by_username("contract")["id"], user["id"])
            token, session = store.create_auth_session(user["id"], expires_at=9999999999)
            self.assertTrue(token)
            store.update_auth_session_last_seen(session["id"], now=42.0)
            self.assertEqual(store.get_auth_session(session["id"])["last_seen_at"], 42.0)
            self.assertTrue(store.revoke_auth_session(session["id"]))
            event_id = store.add_auth_event(event_type="login", result="success", route="/login")
            self.assertTrue(event_id)
            self.assertEqual(len(store.list_auth_events(route="/login")), 1)
            self.assertTrue(store.disable_user(user["id"]))
        finally:
            self.close_store(store)

    def test_runtime_audit_persistence(self):
        store = self.make_store()
        try:
            session_id = store.create_session(kind="contract", name="runtime", metadata={"source": "test"})
            store.add_event(session_id, TraceEvent(trace_id="trace", event_type="decision", payload={"decision": "allow"}))
            store.add_scenario_result(session_id, {"scenario": "safe", "decision": "allow", "passed": True})
            self.assertEqual(store.get_session(session_id)["metadata"], {"source": "test"})
            self.assertEqual(len(store.list_events(session_id)), 1)
            self.assertEqual(len(store.list_scenario_results(session_id)), 1)
            self.assertEqual(store.overview()["session_count"], 1)
        finally:
            self.close_store(store)

    def test_approval_mcp_setup_and_memory_domains(self):
        store = self.make_store()
        try:
            session_id = store.create_session(kind="contract", name="approval")
            approval_id = store.create_pending_approval(session_id=session_id, trace_id="t", tool="fs.read", request={}, guard_response={})
            self.assertEqual(store.get_pending_approval(approval_id)["status"], "pending")
            store.decide_pending_approval(approval_id, "approved", decided_by="tester")
            self.assertEqual(store.list_pending_approvals(status="pending"), [])
            server_id = store.create_mcp_server(name="server", command="python", args=["-V"])
            self.assertEqual(store.get_mcp_server(server_id)["args"], ["-V"])
            self.assertEqual(store.get_mcp_server(server_id)["last_test"], {})
            store.update_mcp_server(server_id, enabled=False)
            self.assertEqual(store.get_mcp_server(server_id)["last_test"], {})
            store.record_mcp_server_test(server_id, {"ok": True})
            self.assertFalse(store.get_mcp_server(server_id)["enabled"])
            operation_id = store.add_setup_operation(operation="verify", status="ok")
            self.assertEqual(store.list_setup_operations()[0]["id"], operation_id)
            store.set_memory_source_status(source_id="memory", status="reviewed", actor="tester")
            self.assertEqual(store.memory_source_status_map(), {"memory": "reviewed"})
        finally:
            self.close_store(store)

    def test_policy_versions_and_releases(self):
        store = self.make_store()
        try:
            path = str(Path(tempfile.gettempdir()) / "traceguard-contract-policy.json")
            first = store.create_policy_version(path=path, config={"rules": []}, created_by="tester")
            self.assertEqual(store.get_policy_version(first)["path"], path)
            self.assertEqual(len(store.list_policy_versions(path)), 1)
            release = store.create_policy_release(path=path, config={"rules": []}, created_by="tester")
            self.assertEqual(store.get_policy_release(release["id"])["status"], "draft")
            self.assertEqual(len(store.list_policy_releases(path)), 1)
            store.submit_policy_release_review(release["id"], actor="tester")
            reviewed = store.review_policy_release(release["id"], reviewer="reviewer", decision="approve")
            self.assertEqual(reviewed["status"], "approved")
            published = store.publish_policy_release(release["id"], publisher="publisher")
            self.assertEqual(published["status"], "published")
            self.assertEqual(store.rollback_policy_release(release["id"], publisher="publisher")["status"], "rolled_back")
        finally:
            self.close_store(store)

    def test_soc_and_qdrant_recovery_ledgers(self):
        store = self.make_store()
        try:
            self.assertIsNone(store.get_soc_delivery("soc", "key"))
            store.record_soc_delivery(connector_id="soc", key="key", status="delivered", attempts=1, response_code=200)
            self.assertEqual(store.get_soc_delivery("soc", "key")["status"], "delivered")
            record = {"migration_id": "migration", "point_id": "point", "point_id_hash": "a", "active_collection": "active", "quarantine_collection": "quarantine", "original_vector_hash": "b", "original_payload_hash": "c", "expected_quarantine_vector_hash": "b", "expected_quarantine_payload_hash": "d", "reason": "test", "evidence_hash": "e", "state": "pending", "requested_action": None, "completed_action": None, "review_verified": False, "attempts": 1, "last_error_code": None}
            store.create_qdrant_recovery_ledger(record)
            self.assertEqual(len(store.list_pending_qdrant_recovery_ledgers()), 1)
            self.assertEqual(store.update_qdrant_recovery_ledger("migration", state="quarantined")["state"], "quarantined")
        finally:
            self.close_store(store)

    def test_worker_backlog_snapshot_shape(self):
        store = self.make_store()
        try:
            snapshot = store.worker_backlog_snapshot(now=100.0)
            self.assertEqual(
                set(snapshot),
                {
                    "pending",
                    "running",
                    "completed",
                    "dead_letter",
                    "queue_depth",
                    "retrying_count",
                    "oldest_pending_age_seconds",
                },
            )
            self.assertEqual(snapshot, {
                "pending": 0,
                "running": 0,
                "completed": 0,
                "dead_letter": 0,
                "queue_depth": 0,
                "retrying_count": 0,
                "oldest_pending_age_seconds": 0.0,
            })
        finally:
            self.close_store(store)

    def test_worker_backlog_snapshot_aggregates_mixed_statuses(self):
        store = self.make_store()
        try:
            retrying = store.enqueue_worker_job(job_type="contract", idempotency_key="retrying", payload={}, next_attempt_at=1)
            store.claim_worker_job(worker_id="contract", now=1)
            store.retry_worker_job(retrying["id"], worker_id="contract", next_attempt_at=100)

            running = store.enqueue_worker_job(job_type="contract", idempotency_key="running", payload={}, next_attempt_at=2)
            self.assertEqual(store.claim_worker_job(worker_id="contract", now=2)["id"], running["id"])

            completed = store.enqueue_worker_job(job_type="contract", idempotency_key="completed", payload={}, next_attempt_at=3)
            self.assertEqual(store.claim_worker_job(worker_id="contract", now=3)["id"], completed["id"])
            store.complete_worker_job(completed["id"], worker_id="contract")

            dead_letter = store.enqueue_worker_job(job_type="contract", idempotency_key="dead-letter", payload={}, next_attempt_at=4)
            self.assertEqual(store.claim_worker_job(worker_id="contract", now=4)["id"], dead_letter["id"])
            store.dead_letter_worker_job(dead_letter["id"], worker_id="contract")

            store.enqueue_worker_job(job_type="contract", idempotency_key="pending", payload={}, next_attempt_at=5)
            snapshot = store.worker_backlog_snapshot(now=retrying["created_at"] + 12.3456)
            self.assertEqual(snapshot, {
                "pending": 2,
                "running": 1,
                "completed": 1,
                "dead_letter": 1,
                "queue_depth": 3,
                "retrying_count": 2,
                "oldest_pending_age_seconds": 12.346,
            })
            self.assertEqual(
                store.worker_backlog_snapshot(now=retrying["created_at"] - 1)["oldest_pending_age_seconds"],
                0.0,
            )
        finally:
            self.close_store(store)
