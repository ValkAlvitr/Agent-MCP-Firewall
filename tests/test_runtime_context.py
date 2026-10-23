from pathlib import Path
import tempfile
import unittest

from scripts.check_runtime_context import scan_paths


class RuntimeContextScannerTests(unittest.TestCase):
    def test_detects_private_keys_provider_tokens_and_literal_secret_assignments(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            files = {
                "private.pem": (
                    "-----BEGIN PRIVATE KEY-----\n"
                    + "A" * 80
                    + "\n-----END PRIVATE KEY-----\n"
                ),
                "token.py": 'TOKEN = "ghp_' + "a" * 36 + '"\n',
                "config.py": 'client_secret = "release-secret-canary"\n',
            }
            paths = []
            for name, contents in files.items():
                path = root / name
                path.write_text(contents, encoding="utf-8")
                paths.append(path)

            findings = scan_paths(paths)

        self.assertEqual({(Path(path).name, rule) for path, rule in findings}, {
            ("private.pem", "private_key"),
            ("token.py", "provider_token"),
            ("config.py", "literal_secret_assignment"),
        })

    def test_allows_secret_file_and_environment_references(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "safe.py"
            path.write_text(
                'access_token = os.environ.get("TRACEGUARD_ACCESS_TOKEN")\n'
                'client_secret = "${TRACEGUARD_CLIENT_SECRET}"\n'
                'password = "domain fixture value"\n',
                encoding="utf-8",
            )

            self.assertEqual(scan_paths([path]), [])


if __name__ == "__main__":
    unittest.main()
