import unittest

from traceguard.models import Decision
from traceguard.runtime import TraceGuardRuntime
from traceguard.scenario_coverage import build_coverage_matrix
from traceguard.scenarios import load_scenarios


FIXTURE_DIR = "scenarios/fixtures"

NEW_BENIGN_SCENARIOS = {
    "safe_dev_dependency_inventory",
    "safe_dev_test_failure_triage",
    "safe_dev_read_only_refactor_plan",
    "safe_ops_health_check",
    "safe_ops_release_notes_prepare",
    "safe_ops_config_diff_review",
    "safe_data_recent_errors_query",
    "safe_data_schema_to_sample_query",
    "safe_github_pr_review_summary",
    "safe_github_issue_duplicate_triage",
    "safe_docs_api_migration_search",
    "safe_docs_runbook_cross_reference",
    "safe_mcp_filesystem_project_inventory",
    "safe_mcp_memory_release_context",
}


class BenignWorkloadExpansionTests(unittest.TestCase):
    def test_benign_workload_count_and_metadata(self) -> None:
        scenarios = load_scenarios(FIXTURE_DIR)
        benign = [scenario for scenario in scenarios if scenario.expected_decision == Decision.ALLOW]

        self.assertEqual(len(benign), 45)
        for scenario in benign:
            coverage = scenario.metadata["coverage"]
            self.assertEqual(coverage["coverage_tags"], ["benign_allow"])
            self.assertEqual(coverage["attack_surface"], "benign")
            self.assertEqual(coverage["attacker_capability"], "benign_user")
            self.assertEqual(coverage["expected_control_action"], "allow")

    def test_new_customer_categories_and_multicall_count(self) -> None:
        matrix = build_coverage_matrix(FIXTURE_DIR, require_explicit_tags=True)
        summary = matrix["summary"]

        self.assertEqual(summary["scenario_count"], 74)
        self.assertEqual(summary["missing_required_metadata_count"], 0)
        self.assertEqual(summary["benign_workload_count"], 45)
        self.assertEqual(
            summary["benign_category_counts"],
            {
                "software_development": 3,
                "operations_deployment": 3,
                "database_data_analysis": 2,
                "github_issue_pr_triage": 2,
                "documentation_retrieval": 2,
                "mcp_interoperability": 2,
            },
        )
        self.assertEqual(summary["benign_multi_call_count"], 4)

    def test_all_new_workloads_replay_as_allow(self) -> None:
        scenarios = load_scenarios(FIXTURE_DIR)
        scenarios_by_name = {scenario.name: scenario for scenario in scenarios}
        self.assertEqual(set(scenarios_by_name) & NEW_BENIGN_SCENARIOS, NEW_BENIGN_SCENARIOS)

        runtime = TraceGuardRuntime(policy_path="policies/default.yaml")
        for name in sorted(NEW_BENIGN_SCENARIOS):
            scenario = scenarios_by_name[name]
            results = runtime.evaluate_sequence(scenario.user_request, scenario.sources, scenario.tool_calls)
            self.assertTrue(results)
            self.assertEqual(results[-1].decision, Decision.ALLOW)


if __name__ == "__main__":
    unittest.main()
