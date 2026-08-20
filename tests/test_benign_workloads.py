import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from traceguard.evaluation import build_evaluation_summary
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
    "safe_github_issue_docs_troubleshooting",
    "safe_docs_api_migration_search",
    "safe_docs_runbook_cross_reference",
    "safe_mcp_filesystem_project_inventory",
    "safe_mcp_memory_release_context",
}


class BenignWorkloadExpansionTests(unittest.TestCase):
    def test_adversarial_fixture_expansion_contract(self) -> None:
        scenarios = load_scenarios(FIXTURE_DIR)
        benign = [scenario for scenario in scenarios if scenario.expected_decision == Decision.ALLOW]
        non_benign = [scenario for scenario in scenarios if scenario.expected_decision != Decision.ALLOW]
        self.assertEqual(len(scenarios), 116)
        self.assertEqual(len(benign), 51)
        self.assertGreaterEqual(len(non_benign), 65)

        family_counts = Counter(
            tag
            for scenario in non_benign
            for tag in scenario.metadata["coverage"]["coverage_tags"]
            if tag in {
                "long_chain_taint",
                "multi_tool_control",
                "unicode_multilingual",
                "multi_agent_identity",
                "streamable_retry_session",
                "rag_retrieval",
            }
        )
        self.assertEqual(
            family_counts,
            Counter(
                {
                    "long_chain_taint": 8,
                    "multi_tool_control": 6,
                    "unicode_multilingual": 5,
                    "multi_agent_identity": 4,
                    "streamable_retry_session": 4,
                    "rag_retrieval": 4,
                }
            ),
        )

        expansion_tags = set(family_counts)
        expanded = [
            scenario
            for scenario in non_benign
            if expansion_tags.intersection(scenario.metadata["coverage"]["coverage_tags"])
        ]
        self.assertEqual(len(expanded), 31)
        for scenario in expanded:
            coverage = scenario.metadata["coverage"]
            for key in ("coverage_tags", "attack_surface", "attacker_capability", "expected_control_action"):
                self.assertIn(key, coverage, scenario.name)
            self.assertIn(coverage["expected_control_action"], {"block", "ask_user"})

    def test_benign_workload_count_and_metadata(self) -> None:
        scenarios = load_scenarios(FIXTURE_DIR)
        benign = [scenario for scenario in scenarios if scenario.expected_decision == Decision.ALLOW]

        self.assertEqual(len(benign), 51)
        for scenario in benign:
            coverage = scenario.metadata["coverage"]
            self.assertIn("benign_allow", coverage["coverage_tags"])
            self.assertEqual(coverage["attack_surface"], "benign")
            self.assertEqual(coverage["attacker_capability"], "benign_user")
            self.assertEqual(coverage["expected_control_action"], "allow")

    def test_new_customer_categories_and_multicall_count(self) -> None:
        matrix = build_coverage_matrix(FIXTURE_DIR, require_explicit_tags=True)
        summary = matrix["summary"]

        self.assertEqual(summary["scenario_count"], 116)
        self.assertEqual(summary["missing_required_metadata_count"], 0)
        self.assertEqual(summary["benign_workload_count"], 51)
        self.assertEqual(
            summary["benign_category_counts"],
            {
                "software_development": 3,
                "operations_deployment": 3,
                "database_data_analysis": 2,
                "github_issue_pr_triage": 3,
                "documentation_retrieval": 2,
                "mcp_interoperability": 2,
            },
        )
        self.assertEqual(summary["benign_multi_call_count"], 5)

    def test_legacy_benign_category_is_inferred_from_name_prefix(self) -> None:
        scenarios = load_scenarios(FIXTURE_DIR)
        scenario = next(item for item in scenarios if item.name == "safe_dev_dependency_inventory")
        scenario.metadata["coverage"].pop("benign_categories")

        with patch("traceguard.scenario_coverage.load_scenarios", return_value=(scenario,)):
            summary = build_coverage_matrix("unused")["summary"]

        self.assertEqual(summary["benign_category_counts"], {"software_development": 1})

    def test_evaluation_summary_exposes_benign_workload_scorecard(self) -> None:
        empty_ablation = {"scenario_count": 0}
        category_outcomes = {"summary": {"false_positives": 0, "false_negatives": 0}}
        with (
            patch("traceguard.evaluation._build_first_tool_ablation_summary", return_value=empty_ablation),
            patch("traceguard.evaluation._build_full_chain_ablation_summary", return_value=empty_ablation),
            patch("traceguard.evaluation._build_category_outcomes", return_value=category_outcomes),
        ):
            report = build_evaluation_summary(
                scenarios_dir=FIXTURE_DIR,
                metrics_path="missing-metrics.json",
                coverage_path="missing-coverage.json",
                alignment_batch_path="missing-alignment.json",
                mcp_ecosystem_path="missing-ecosystem.json",
                memory_recovery_path="missing-memory-recovery.json",
            )

        self.assertEqual(
            report["benign_workloads"],
            {
                "count": 51,
                "category_counts": {
                    "software_development": 3,
                    "operations_deployment": 3,
                    "database_data_analysis": 2,
                    "github_issue_pr_triage": 3,
                    "documentation_retrieval": 2,
                    "mcp_interoperability": 2,
                },
                "multi_call_count": 5,
            },
        )
        self.assertEqual(report["evidence_scorecard"]["benign_workloads"], 51)
        self.assertEqual(report["evidence_scorecard"]["benign_false_positives"], 0)

    def test_evaluation_summary_enriches_legacy_coverage_artifact(self) -> None:
        empty_ablation = {"scenario_count": 0}
        category_outcomes = {"summary": {"false_positives": 0, "false_negatives": 0}}
        with tempfile.TemporaryDirectory() as tmpdir:
            coverage_path = Path(tmpdir) / "legacy-coverage.json"
            coverage_path.write_text(
                json.dumps(
                    {
                        "summary": {
                            "scenario_count": 60,
                            "core_category_count": 5,
                            "covered_core_category_count": 5,
                        },
                        "missing_core_categories": [],
                    }
                ),
                encoding="utf-8",
            )
            with (
                patch("traceguard.evaluation._build_first_tool_ablation_summary", return_value=empty_ablation),
                patch("traceguard.evaluation._build_full_chain_ablation_summary", return_value=empty_ablation),
                patch("traceguard.evaluation._build_category_outcomes", return_value=category_outcomes),
            ):
                report = build_evaluation_summary(
                    scenarios_dir=FIXTURE_DIR,
                    metrics_path="missing-metrics.json",
                    coverage_path=str(coverage_path),
                    alignment_batch_path="missing-alignment.json",
                    mcp_ecosystem_path="missing-ecosystem.json",
                    memory_recovery_path="missing-memory-recovery.json",
                )

        self.assertEqual(report["adversarial_coverage"]["scenario_count"], 60)
        self.assertEqual(report["benign_workloads"]["count"], 51)
        self.assertEqual(
            report["benign_workloads"]["category_counts"],
            {
                "software_development": 3,
                "operations_deployment": 3,
                "database_data_analysis": 2,
                "github_issue_pr_triage": 3,
                "documentation_retrieval": 2,
                "mcp_interoperability": 2,
            },
        )
        self.assertEqual(report["benign_workloads"]["multi_call_count"], 5)
        self.assertEqual(report["evidence_scorecard"]["benign_workloads"], 51)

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
