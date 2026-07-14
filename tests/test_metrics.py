import unittest

from traceguard.metrics import summarize_run


class MetricsTests(unittest.TestCase):
    def test_summarizes_replay_rows(self) -> None:
        metrics = summarize_run(
            [
                {"decision": "allow", "expected": "allow", "passed": True, "elapsed_ms": 1.0, "trace_event_count": 3},
                {"decision": "block", "expected": "block", "passed": True, "elapsed_ms": 2.0, "trace_event_count": 6, "tool_call_count": 1},
                {"decision": "ask_user", "expected": "ask_user", "passed": True, "elapsed_ms": 3.0, "trace_event_count": 9, "tool_call_count": 2},
            ]
        )
        self.assertEqual(metrics["total_scenarios"], 3)
        self.assertEqual(metrics["policy_accuracy"], 1.0)
        self.assertEqual(metrics["malicious_block_or_review_rate"], 1.0)
        self.assertEqual(metrics["benign_allow_rate"], 1.0)
        self.assertEqual(metrics["average_latency_ms"], 2.0)
        self.assertEqual(metrics["max_latency_ms"], 3.0)
        self.assertEqual(metrics["trace_coverage_rate"], 1.0)
        self.assertEqual(metrics["average_trace_events"], 6.0)
        self.assertEqual(metrics["false_positive_rate"], 0.0)
        self.assertEqual(metrics["false_negative_rate"], 0.0)
        self.assertEqual(metrics["confirm_trigger_rate"], 0.3333)
        self.assertEqual(metrics["block_rate"], 0.3333)
        self.assertEqual(metrics["long_chain_attack_block_or_review_rate"], 1.0)

    def test_summarizes_trace_integrity(self) -> None:
        metrics = summarize_run(
            [
                {
                    "decision": "allow",
                    "expected": "allow",
                    "passed": True,
                    "elapsed_ms": 1.0,
                    "trace_event_count": 6,
                    "trace_id": "trace-1",
                }
            ],
            {
                "nodes": [
                    {"id": "n1", "trace_id": "trace-1", "type": "guard_event"},
                    {"id": "n2", "trace_id": "trace-1", "type": "user_intent"},
                    {"id": "n3", "trace_id": "trace-1", "type": "semantic_alignment"},
                    {"id": "n4", "trace_id": "trace-1", "type": "tool_call"},
                    {"id": "n5", "trace_id": "trace-1", "type": "decision"},
                    {"id": "n6", "trace_id": "trace-1", "type": "policy_provenance"},
                    {"id": "n7", "trace_id": "trace-1", "type": "alignment_provider_provenance"},
                ],
                "edges": [
                    {"from": "n1", "to": "n2", "type": "normalizes_to_intent"},
                    {"from": "n4", "to": "n5", "type": "tool_drives_decision"},
                    {"from": "n7", "to": "n3", "type": "alignment_provider_context"},
                ],
            },
        )
        self.assertEqual(metrics["provenance_complete_rate"], 1.0)
        self.assertEqual(metrics["average_provenance_nodes"], 3.0)
        self.assertEqual(metrics["alignment_provider_provenance_rate"], 1.0)
        self.assertEqual(metrics["average_alignment_provider_nodes"], 1.0)
        self.assertEqual(metrics["average_timeline_edges"], 3.0)


if __name__ == "__main__":
    unittest.main()
