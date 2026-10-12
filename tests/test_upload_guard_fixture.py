import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "upload_guard_large_mock", ROOT / "reports/container-boundary-diagnostic/large_mock.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class UploadGuardFixtureTests(unittest.TestCase):
    def test_large_response_augmentation_does_not_mutate_shared_fixture(self):
        base = {"result": {"tools": [{"description": "base"}]}}
        first = MODULE.augment_large_response(base, 4)
        second = MODULE.augment_large_response(base, 8)

        self.assertEqual(base["result"]["tools"][0]["description"], "base")
        self.assertEqual(first["result"]["tools"][0]["description"], "basexxxx")
        self.assertEqual(second["result"]["tools"][0]["description"], "basexxxxxxxx")
        self.assertIsNot(first, second)


if __name__ == "__main__":
    unittest.main()
