import importlib.metadata
import pathlib
import tomllib
import unittest


PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]


class AgentSdkDependencyTests(unittest.TestCase):
    def test_project_declares_verified_agent_sdk_ranges(self):
        with (PROJECT_ROOT / "pyproject.toml").open("rb") as pyproject_file:
            dependencies = tomllib.load(pyproject_file)["project"]["dependencies"]

        expected_dependencies = {
            "langchain>=1.3.13,<1.4",
            "langgraph>=1.2.9,<1.3",
            "autogen-core>=0.7.5,<0.8",
            "autogen-agentchat>=0.7.5,<0.8",
        }

        self.assertTrue(expected_dependencies.issubset(dependencies))

    def test_installed_agent_sdks_are_on_verified_minor_versions(self):
        expected_version_prefixes = {
            "langchain": "1.3.",
            "langgraph": "1.2.",
            "autogen-core": "0.7.",
            "autogen-agentchat": "0.7.",
        }

        for distribution, version_prefix in expected_version_prefixes.items():
            with self.subTest(distribution=distribution):
                version = importlib.metadata.version(distribution)
                self.assertTrue(version.startswith(version_prefix), version)


if __name__ == "__main__":
    unittest.main()
