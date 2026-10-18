from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from demo.live_event_store import LiveEventStore


class LiveEventStoreCounterTests(unittest.TestCase):
    def test_snapshot_separates_model_requests_from_tool_backend_calls(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = LiveEventStore(Path(directory) / "events.sqlite3")
            event = store.record(
                "operator",
                run_id="run-child-1",
                trace_id="trace-child-1",
                scenario_id="model_subagent_benign",
                kind="scenario",
                result={
                    "decision": "allow",
                    "risk": "low",
                    "backend_type": "model_guarded_subagent_agent",
                    "backend_calls": 1,
                    "tool_backend_calls": 0,
                    "model_requests": 2,
                    "child_agent_model_requests": 1,
                    "child_agent_calls": 1,
                    "execution_status": "child_agent_completed",
                },
                trace={"nodes": [], "edges": []},
                backend_calls=1,
            )

            snapshot = store.snapshot("operator")

            self.assertEqual(event["backend_calls"], 1)
            self.assertEqual(event["tool_backend_calls"], 0)
            self.assertEqual(event["model_requests"], 2)
            self.assertEqual(event["child_agent_model_requests"], 1)
            self.assertEqual(snapshot["stats"]["scenario_backend_calls"], 1)
            self.assertEqual(snapshot["stats"]["scenario_tool_backend_calls"], 0)
            self.assertEqual(snapshot["stats"]["scenario_model_requests"], 2)

    def test_existing_database_migration_preserves_events_and_reclassifies_counts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database_path = Path(directory) / "events.sqlite3"
            connection = sqlite3.connect(database_path)
            connection.execute(
                """CREATE TABLE demo_events (
                    cursor INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    trace_id TEXT NOT NULL,
                    scenario_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    backend_calls INTEGER NOT NULL,
                    result_json TEXT NOT NULL,
                    trace_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                )"""
            )
            connection.execute(
                """INSERT INTO demo_events
                   (username, run_id, trace_id, scenario_id, kind, decision,
                    backend_calls, result_json, trace_json, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    "operator", "run-child-legacy", "trace-child-legacy", "model_subagent_benign",
                    "scenario", "allow", 1,
                    json.dumps({
                        "backend_type": "model_guarded_subagent_agent",
                        "backend_calls": 1,
                        "model_tool_call_id": "parent-model-call",
                        "child_agent_calls": 1,
                    }),
                    json.dumps({"nodes": [], "edges": []}), 100.0,
                ),
            )
            connection.commit()
            connection.close()

            store = LiveEventStore(database_path)
            snapshot = store.snapshot("operator")

            self.assertEqual(snapshot["stats"]["runs"], 1)
            self.assertEqual(snapshot["stats"]["scenario_backend_calls"], 1)
            self.assertEqual(snapshot["stats"]["scenario_tool_backend_calls"], 0)
            self.assertEqual(snapshot["stats"]["scenario_model_requests"], 2)
            self.assertEqual(snapshot["events"][0]["trace_id"], "trace-child-legacy")


if __name__ == "__main__":
    unittest.main()
