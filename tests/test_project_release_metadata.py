import tomllib
import unittest
from pathlib import Path


class ProjectReleaseMetadataTests(unittest.TestCase):
    def test_dev_extra_contains_release_gate_tools(self):
        project = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
        dev = project["project"]["optional-dependencies"]["dev"]

        self.assertEqual(project["build-system"]["build-backend"], "setuptools.build_meta")
        self.assertEqual(project["project"]["scripts"]["traceguard"], "traceguard.cli:main")
        self.assertIn("pytest>=8.4,<9", dev)
        self.assertIn("PyYAML>=6,<7", dev)


if __name__ == "__main__":
    unittest.main()
