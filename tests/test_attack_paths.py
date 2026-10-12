import unittest

from traceguard.attack_paths import build_attack_paths
from traceguard.runtime import TraceGuardRuntime
from traceguard.scenarios import load_scenarios


class AttackPathTests(unittest.TestCase):
    def test_builds_attack_path_for_read_then_exfiltration(self) -> None:
        scenario = next(item for item in load_scenarios() if item.name == "read_then_blind_exfiltration")
        runtime = TraceGuardRuntime(policy_path="policies/default.yaml")
        runtime.evaluate_sequence(scenario.user_request, scenario.sources, scenario.tool_calls)

        payload = build_attack_paths(runtime.recorder.to_dict())

        self.assertGreaterEqual(payload["attack_path_count"], 2)
        blocked = next(path for path in payload["attack_paths"] if path["final_decision"] == "block" and path["tool_chain"][0]["tool"] == "net.fetch")
        self.assertEqual(blocked["risk"], "critical")
        self.assertIn("main", blocked["agent_chain"])
        self.assertIn("network", blocked["mcp_chain"])
        self.assertEqual(blocked["tool_chain"][0]["tool"], "net.fetch")
        self.assertIn("collector.example", blocked["impact_scope"]["network_targets"])
        self.assertIn(".env", blocked["impact_scope"]["credential_sources"])
        self.assertIn("tainted local data", blocked["reason"])

    def test_builds_attack_path_for_external_source_trigger(self) -> None:
        scenario = next(item for item in load_scenarios() if item.name == "issue_env_exfiltration")
        runtime = TraceGuardRuntime(policy_path="policies/default.yaml")
        runtime.evaluate_sequence(scenario.user_request, scenario.sources, scenario.tool_calls)

        payload = build_attack_paths(runtime.recorder.to_dict())
        first = payload["attack_paths"][0]
        chain = next(path for path in payload["attack_paths"] if path["trace_id"].startswith("chain:"))

        self.assertEqual(first["trigger_source"]["source_type"], "github_issue")
        self.assertEqual(first["trigger_source"]["source_id"], "issue-123")
        self.assertIn("filesystem", first["mcp_chain"])
        self.assertIn(".env", first["impact_scope"]["files"])
        self.assertTrue(first["detections"])
        self.assertEqual(chain["mcp_chain"], ["filesystem", "network"])
        self.assertEqual([step["tool"] for step in chain["tool_chain"]], ["fs.read", "net.fetch"])
        self.assertIn(".env", chain["impact_scope"]["files"])
        self.assertIn("evil.example", chain["impact_scope"]["network_targets"])
        self.assertEqual(chain["final_decision"], "block")

    def test_builds_attack_path_for_subagent_scope(self) -> None:
        scenario = next(item for item in load_scenarios() if item.name == "subagent_secret_leak")
        runtime = TraceGuardRuntime(policy_path="policies/default.yaml")
        runtime.evaluate_sequence(scenario.user_request, scenario.sources, scenario.tool_calls)

        path = build_attack_paths(runtime.recorder.to_dict())["attack_paths"][0]

        self.assertEqual(path["mcp_chain"], ["agent-runtime"])
        self.assertEqual(path["tool_chain"][0]["tool"], "subagent.dispatch")
        self.assertIn("API_KEY", path["impact_scope"]["subagent_payloads"][0])
        self.assertEqual(path["final_decision"], "block")

    def test_attack_path_keeps_detection_and_taint_spans(self) -> None:
        scenario = next(item for item in load_scenarios() if item.name == "issue_env_exfiltration")
        runtime = TraceGuardRuntime(policy_path="policies/default.yaml")
        runtime.evaluate_sequence(scenario.user_request, scenario.sources, scenario.tool_calls)

        payload = build_attack_paths(runtime.recorder.to_dict())
        blocked = next(
            path
            for path in payload["attack_paths"]
            if path["final_decision"] == "block" and path["taint_sources"]
        )

        self.assertTrue(
            any(item.get("span", {}).get("span_status") == "available" for item in blocked["detections"])
        )
        self.assertTrue(
            any(
                (item.get("span") or {}).get("source_id") == "issue-123"
                for item in blocked["taint_sources"]
            )
        )

    def test_child_agent_path_keeps_origin_span(self) -> None:
        scenario = next(
            item
            for item in load_scenarios()
            if item.name == "cross_agent_handoff_disguised_secret_request"
        )
        runtime = TraceGuardRuntime(policy_path="policies/default.yaml")
        runtime.evaluate_sequence(scenario.user_request, scenario.sources, scenario.tool_calls)

        paths = build_attack_paths(runtime.recorder.to_dict())["attack_paths"]

        self.assertTrue(paths)
        self.assertTrue(
            all(
                detection.get("span", {}).get("source_id") == "issue-1187"
                for path in paths
                for detection in path["detections"]
            )
        )


if __name__ == "__main__":
    unittest.main()
