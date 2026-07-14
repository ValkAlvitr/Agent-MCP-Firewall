import json
import tempfile
import unittest
from pathlib import Path

from traceguard.policy_profiles import export_policy_profile, list_policy_profiles, save_policy_profile


class PolicyProfilesTests(unittest.TestCase):
    def test_lists_builtin_profiles(self) -> None:
        profiles = list_policy_profiles()
        names = {profile["name"] for profile in profiles}
        self.assertIn("default", names)
        self.assertIn("balanced", names)
        self.assertIn("strict", names)

    def test_exports_and_saves_policy_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir) / "exported.json"
            result = export_policy_profile("strict", out=out)
            self.assertTrue(out.exists())
            self.assertIn("config", result)

            saved_path = Path(tmpdir) / "saved.json"
            saved = save_policy_profile(
                saved_path,
                {
                    "sensitive_paths": [".env"],
                    "secret_keys": ["token"],
                    "dangerous_exec_patterns": ["curl.*\\|\\s*bash"],
                },
            )
            self.assertTrue(Path(saved["path"]).exists())
            content = json.loads(Path(saved["path"]).read_text(encoding="utf-8"))
            self.assertEqual(content["secret_keys"], ["token"])


if __name__ == "__main__":
    unittest.main()
