import unittest
from pathlib import Path


class CliStoreFactoryTests(unittest.TestCase):
    def test_cli_has_no_direct_audit_store_construction(self) -> None:
        source = Path("traceguard/cli.py").read_text(encoding="utf-8")
        self.assertNotIn("AuditStore(", source)


if __name__ == "__main__":
    unittest.main()
