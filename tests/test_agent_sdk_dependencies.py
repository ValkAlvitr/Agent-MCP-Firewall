import importlib.metadata
import pathlib
import unittest

from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib


PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]
EXPECTED_AGENT_SDK_SPECIFIERS = {
    "langchain": SpecifierSet(">=1.3.13,<1.4"),
    "langgraph": SpecifierSet(">=1.2.9,<1.3"),
    "autogen-core": SpecifierSet(">=0.7.5,<0.8"),
    "autogen-agentchat": SpecifierSet(">=0.7.5,<0.8"),
}


def project_requirements():
    with (PROJECT_ROOT / "pyproject.toml").open("rb") as pyproject_file:
        dependencies = tomllib.load(pyproject_file)["project"]["dependencies"]

    return [Requirement(dependency) for dependency in dependencies]


class AgentSdkDependencyTests(unittest.TestCase):
    def test_project_declares_verified_agent_sdk_ranges(self):
        requirements_by_name = {}
        for requirement in project_requirements():
            name = canonicalize_name(requirement.name)
            requirements_by_name.setdefault(name, []).append(requirement)

        for distribution, expected_specifier in EXPECTED_AGENT_SDK_SPECIFIERS.items():
            with self.subTest(distribution=distribution):
                requirements = requirements_by_name.get(distribution, [])
                self.assertEqual(len(requirements), 1)
                self.assertEqual(requirements[0].specifier, expected_specifier)
                self.assertIsNone(requirements[0].marker)

        tomli_requirements = requirements_by_name.get("tomli", [])
        self.assertEqual(len(tomli_requirements), 1)
        self.assertEqual(tomli_requirements[0].specifier, SpecifierSet(">=2,<3"))
        expected_marker = Requirement("tomli; python_version < '3.11'").marker
        self.assertEqual(tomli_requirements[0].marker, expected_marker)

    def test_installed_agent_sdks_satisfy_declared_specifiers(self):
        requirements_by_name = {
            canonicalize_name(requirement.name): requirement
            for requirement in project_requirements()
        }

        for distribution in EXPECTED_AGENT_SDK_SPECIFIERS:
            with self.subTest(distribution=distribution):
                requirement = requirements_by_name[distribution]
                installed_version = Version(importlib.metadata.version(distribution))
                self.assertIn(installed_version, requirement.specifier)

    def test_openai_compatible_demo_client_dependency_is_declared(self):
        requirements_by_name = {
            canonicalize_name(requirement.name): requirement
            for requirement in project_requirements()
        }

        requirement = requirements_by_name["openai"]
        self.assertEqual(requirement.specifier, SpecifierSet(">=2.46,<3"))
        installed_version = Version(importlib.metadata.version("openai"))
        self.assertIn(installed_version, requirement.specifier)


if __name__ == "__main__":
    unittest.main()
