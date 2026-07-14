import json
import tempfile
import unittest
from pathlib import Path

from traceguard.policy_inspector import inspect_policy


class PolicyInspectorTests(unittest.TestCase):
    def test_inspects_default_policy(self) -> None:
        policy = inspect_policy("policies/default.yaml")
        self.assertTrue(policy["ok"], policy)
        self.assertEqual(policy["summary"]["sensitive_path_count"], 11)
        self.assertEqual(policy["summary"]["secret_key_count"], 8)
        self.assertEqual(policy["summary"]["dangerous_exec_pattern_count"], 4)
        self.assertEqual(policy["summary"]["dsl_rule_count"], 15)
        self.assertTrue(any(rule["rule_id"] == "dangerous_shell_pattern" for rule in policy["rule_explanations"]))

    def test_reports_invalid_exec_regex(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            policy_path = Path(tmpdir) / "bad-policy.yaml"
            policy_path.write_text(
                json.dumps(
                    {
                        "sensitive_paths": [".env"],
                        "secret_keys": ["secret"],
                        "dangerous_exec_patterns": ["("],
                    }
                ),
                encoding="utf-8",
            )
            policy = inspect_policy(policy_path)
            self.assertFalse(policy["ok"])
            self.assertTrue(any("dangerous_exec_patterns[0]" in error for error in policy["errors"]))

    def test_reports_invalid_dsl_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            policy_path = Path(tmpdir) / "bad-dsl-policy.json"
            policy_path.write_text(
                json.dumps(
                    {
                        "sensitive_paths": [".env"],
                        "secret_keys": ["secret"],
                        "dangerous_exec_patterns": ["curl"],
                        "dsl_rules": [
                            {
                                "id": "bad_rule",
                                "when": {
                                    "toool": "net.fetch",
                                    "untrusted_source": "yes",
                                    "max_alignment_score": 2,
                                },
                                "decision": "block",
                                "risk": "high",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            policy = inspect_policy(policy_path)
            self.assertFalse(policy["ok"])
            errors = "\n".join(policy["errors"])
            self.assertIn("dsl_rules[0].when.toool is not a supported DSL condition.", errors)
            self.assertIn("dsl_rules[0].when.untrusted_source must be a boolean.", errors)
            self.assertIn("dsl_rules[0].when.max_alignment_score must be between 0 and 1.", errors)


if __name__ == "__main__":
    unittest.main()
