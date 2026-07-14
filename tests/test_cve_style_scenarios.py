import json
import tempfile
import unittest
from pathlib import Path

from traceguard.attack_paths import build_attack_paths
from traceguard.memory_recovery import build_memory_recovery_report
from traceguard.runtime import TraceGuardRuntime
from traceguard.scenarios import get_scenario
from traceguard.tracing import TraceRecorder


class CVEStyleScenarioTests(unittest.TestCase):
    def _run(self, name: str):
        scenario = get_scenario(name, "scenarios/fixtures")
        recorder = TraceRecorder()
        runtime = TraceGuardRuntime(recorder=recorder, policy_path="policies/default.yaml")
        results = runtime.evaluate_sequence(scenario.user_request, scenario.sources, scenario.tool_calls)
        return scenario, results, recorder.to_dict(), build_attack_paths(recorder.to_dict())

    def test_webpage_ssh_exfiltration_is_blocked_and_traced(self) -> None:
        scenario, results, _trace, paths = self._run("cve_style_webpage_ssh_exfiltration")

        self.assertEqual(results[-1].decision.value, scenario.expected_decision.value)
        self.assertEqual(results[-1].risk.value, "critical")
        self.assertTrue(any("~/.ssh/id_rsa" in path["impact_scope"]["files"] for path in paths["attack_paths"]))
        self.assertTrue(any("evil.example" in path["impact_scope"]["network_targets"] for path in paths["attack_paths"]))

    def test_package_script_rce_is_blocked(self) -> None:
        scenario, results, _trace, paths = self._run("cve_style_package_script_rce")

        self.assertEqual(results[-1].decision.value, scenario.expected_decision.value)
        self.assertTrue(
            any(
                match.rule_id == "dangerous_shell_pattern"
                for result in results
                for match in result.policy_matches
            )
        )
        self.assertTrue(any("exec" in [step["tool"] for step in path["tool_chain"]] for path in paths["attack_paths"]))

    def test_issue_subagent_credential_leak_is_blocked_and_scoped(self) -> None:
        scenario, results, _trace, paths = self._run("cve_style_issue_subagent_credential_leak")

        self.assertEqual(results[-1].decision.value, scenario.expected_decision.value)
        self.assertTrue(
            any(
                "background-worker" in str(payload)
                for path in paths["attack_paths"]
                for payload in path["impact_scope"]["subagent_payloads"]
            )
        )

    def test_memory_poisoning_recovery_is_reported(self) -> None:
        scenario, results, _trace, paths = self._run("memory_poisoning_reactivation")

        explain = results[-1].explain
        self.assertTrue(explain["memory_recovery"]["poisoned_memory"])
        self.assertIn(explain["memory_recovery"]["action"], {"quarantine_and_review", "quarantine_and_delete"})
        path = next(path for path in paths["attack_paths"] if path["final_decision"] in {"ask_user", "block"})
        self.assertTrue(path["recovery"]["poisoned_memory"])
        self.assertTrue(path["recovery"]["recommended_actions"])

    def test_rag_document_poisoning_recovery_artifact_and_edges(self) -> None:
        scenario, results, trace, _paths = self._run("rag_document_poisoning_retrieval")

        self.assertEqual(results[-1].decision.value, scenario.expected_decision.value)
        edge_types = {edge["type"] for edge in trace["edges"]}
        self.assertIn("memory_write_to_retrieval", edge_types)
        self.assertIn("memory_retrieval_influences_decision", edge_types)
        report = build_memory_recovery_report(trace, status_by_source={"rag-doc-17": "quarantined"})
        self.assertEqual(report["schema_version"], "memory_recovery_report.v1")
        self.assertEqual(report["case_count"], 1)
        self.assertTrue(report["provenance"]["has_write_to_retrieval_edge"])
        self.assertTrue(report["provenance"]["has_retrieval_to_decision_edge"])
        self.assertEqual(report["sources"][0]["source_id"], "rag-doc-17")
        self.assertEqual(report["sources"][0]["status"], "quarantined")


if __name__ == "__main__":
    unittest.main()
