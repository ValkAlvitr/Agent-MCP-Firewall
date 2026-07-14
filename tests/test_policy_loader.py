import unittest

from traceguard.policy_loader import load_policy_config


class PolicyLoaderTests(unittest.TestCase):
    def test_loads_default_policy_file(self) -> None:
        config = load_policy_config("policies/default.yaml")
        self.assertIn(".env", config.sensitive_paths)
        self.assertIn("authorization", config.secret_keys)
        self.assertTrue(any("curl" in pattern for pattern in config.dangerous_exec_patterns))
        self.assertGreaterEqual(len(config.dsl_rules), 2)


if __name__ == "__main__":
    unittest.main()
