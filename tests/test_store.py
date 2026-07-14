import tempfile
import unittest
from pathlib import Path

from traceguard.runtime import TraceGuardRuntime
from traceguard.scenarios import get_scenario
from traceguard.store import AuditStore
from traceguard.tracing import TraceRecorder


class AuditStoreTests(unittest.TestCase):
    def test_runtime_events_and_scenario_results_are_persisted(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "audit.db"
            store = AuditStore(db_path)
            try:
                scenario = get_scenario("safe_readme_read")
                session_id = store.create_session(
                    kind="scenario",
                    name=scenario.name,
                    user_request=scenario.user_request,
                )
                recorder = TraceRecorder(audit_store=store, session_id=session_id)
                runtime = TraceGuardRuntime(recorder=recorder)
                result = runtime.evaluate(scenario.user_request, scenario.sources, scenario.tool_calls[0])
                store.add_scenario_result(
                    session_id,
                    {
                        "scenario": scenario.name,
                        "decision": result.decision.value,
                        "risk": result.risk.value,
                        "expected": scenario.expected_decision.value,
                        "passed": True,
                        "elapsed_ms": 1.0,
                        "trace_event_count": len(recorder.events),
                    },
                )

                sessions = store.list_sessions()
                self.assertEqual(len(sessions), 1)
                self.assertEqual(sessions[0]["scenario_count"], 1)
                self.assertGreater(sessions[0]["event_count"], 0)

                events = store.list_events(session_id)
                self.assertTrue(any(event["event_type"] == "decision" for event in events))

                overview = store.overview()
                self.assertEqual(overview["session_count"], 1)
                self.assertEqual(overview["scenario_metrics"]["total_scenarios"], 1)
                self.assertEqual(overview["scenario_metrics"]["benign_allow_rate"], 1.0)
            finally:
                store.close()

    def test_pending_approval_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store = AuditStore(Path(tmpdir) / "audit.db")
            try:
                session_id = store.create_session(kind="mcp_stdio", name="demo")
                approval_id = store.create_pending_approval(
                    session_id=session_id,
                    trace_id="trace-1",
                    tool="fs.read",
                    request={"method": "tools/call"},
                    guard_response={"decision": "ask_user", "reason": "sensitive path"},
                )
                pending = store.list_pending_approvals(status="pending")
                self.assertEqual(len(pending), 1)
                self.assertEqual(pending[0]["id"], approval_id)

                approved = store.decide_pending_approval(approval_id, "approved", decided_by="unit-test")
                self.assertEqual(approved["status"], "approved")
                self.assertEqual(store.list_pending_approvals(status="pending"), [])
                self.assertEqual(store.get_pending_approval(approval_id)["decided_by"], "unit-test")
            finally:
                store.close()

    def test_mcp_server_config_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store = AuditStore(Path(tmpdir) / "audit.db")
            try:
                server_id = store.create_mcp_server(
                    name="demo",
                    command="python",
                    args=["demo/mock_mcp_server.py"],
                    env={"TRACEGUARD_TEST": "1"},
                )
                servers = store.list_mcp_servers()
                self.assertEqual(len(servers), 1)
                self.assertEqual(servers[0]["id"], server_id)
                self.assertEqual(servers[0]["args"], ["demo/mock_mcp_server.py"])
                self.assertTrue(servers[0]["enabled"])
                self.assertEqual(store.overview()["mcp_server_count"], 1)

                updated = store.update_mcp_server(server_id, name="mock-demo", enabled=False)
                self.assertEqual(updated["name"], "mock-demo")
                self.assertFalse(updated["enabled"])

                tested = store.record_mcp_server_test(
                    server_id,
                    {
                        "ok": True,
                        "tool_count": 3,
                        "traceguard": {
                            "tool_provenance": [
                                {"namespace": "demo:fs.read", "description_sha256": "a" * 64}
                            ]
                        },
                    },
                )
                self.assertTrue(tested["last_test_ok"])
                self.assertEqual(tested["last_test"]["tool_count"], 3)
                self.assertEqual(tested["last_test"]["traceguard"]["tool_provenance"][0]["namespace"], "demo:fs.read")
                self.assertFalse(tested["last_test"]["tool_drift"]["has_drift"])

                drifted = store.record_mcp_server_test(
                    server_id,
                    {
                        "ok": True,
                        "tool_count": 3,
                        "traceguard": {
                            "tool_provenance": [
                                {"namespace": "demo:fs.read", "description_sha256": "b" * 64}
                            ]
                        },
                    },
                )
                self.assertTrue(drifted["last_test"]["tool_drift"]["has_drift"])
                self.assertEqual(
                    drifted["last_test"]["tool_drift"]["changed"][0]["changed_fields"],
                    ["description_sha256"],
                )

                self.assertTrue(store.delete_mcp_server(server_id))
                self.assertEqual(store.list_mcp_servers(), [])
            finally:
                store.close()

    def test_mcp_streamable_http_server_config_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store = AuditStore(Path(tmpdir) / "audit.db")
            try:
                server_id = store.create_mcp_server(
                    name="http-fetch",
                    transport="streamable_http",
                    command="http://127.0.0.1:8898/mcp/fetch",
                )
                server = store.get_mcp_server(server_id)
                self.assertEqual(server["transport"], "streamable_http")
                self.assertEqual(server["command"], "http://127.0.0.1:8898/mcp/fetch")
                self.assertEqual(server["args"], [])

                tested = store.record_mcp_server_test(
                    server_id,
                    {
                        "ok": True,
                        "transport": "streamable_http",
                        "endpoint": server["command"],
                        "tool_count": 1,
                        "traceguard": {
                            "tool_provenance": [
                                {"namespace": "http-fetch:fetch", "description_sha256": "a" * 64}
                            ]
                        },
                    },
                )
                self.assertTrue(tested["last_test_ok"])
                self.assertEqual(tested["last_test"]["transport"], "streamable_http")
                self.assertFalse(tested["last_test"]["tool_drift"]["has_drift"])
            finally:
                store.close()

    def test_setup_operation_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store = AuditStore(Path(tmpdir) / "audit.db")
            try:
                operation_id = store.add_setup_operation(
                    operation="install",
                    target_path="/tmp/mcp.json",
                    status="ok",
                    detail={"backup_path": "/tmp/mcp.json.traceguard-backup", "protected_entry_count": 1},
                    elapsed_ms=12.5,
                )
                failed_id = store.add_setup_operation(
                    operation="verify",
                    target_path="/tmp/mcp.json",
                    status="error",
                    error="MCP config does not contain TraceGuard protected entries.",
                )

                operations = store.list_setup_operations()
                self.assertEqual([row["id"] for row in operations], [failed_id, operation_id])
                self.assertEqual(operations[0]["status"], "error")
                self.assertEqual(operations[1]["detail"]["protected_entry_count"], 1)
                self.assertEqual(operations[1]["elapsed_ms"], 12.5)
            finally:
                store.close()

    def test_memory_source_status_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store = AuditStore(Path(tmpdir) / "audit.db")
            try:
                quarantined = store.set_memory_source_status(source_id="memory-77", status="quarantined", note="poisoned", actor="unit")
                self.assertEqual(quarantined["status"], "quarantined")
                reviewed = store.set_memory_source_status(source_id="memory-77", status="reviewed", note="removed", actor="unit")
                self.assertEqual(reviewed["status"], "reviewed")
                self.assertEqual(store.memory_source_status_map(), {"memory-77": "reviewed"})
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
