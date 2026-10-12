import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WITHOUT_QDRANT = """
import importlib.abc
import runpy
import sys

class NoQdrant(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'qdrant_client' or fullname.startswith('qdrant_client.'):
            raise ModuleNotFoundError('Qdrant deliberately unavailable', name='qdrant_client')

sys.meta_path.insert(0, NoQdrant())
sys.argv = ['traceguard', *sys.argv[1:]]
runpy.run_module('traceguard.cli', run_name='__main__')
"""


class CLIDependencyTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-c", WITHOUT_QDRANT, *args], cwd=ROOT,
            capture_output=True, text=True, timeout=30,
        )

    def test_core_commands_work_without_qdrant(self):
        for command in ("--help", "list-scenarios", "scenario-coverage"):
            with self.subTest(command=command):
                result = self.run_cli(command)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(result.stdout)

    def test_replay_works_without_qdrant(self):
        with tempfile.TemporaryDirectory() as directory:
            outputs = []
            for flag in ("trace-out", "html-out", "attack-paths-out", "soc-out", "coverage-out"):
                outputs.extend(["--" + flag, str(Path(directory, flag))])
            result = self.run_cli("run-scenario", "safe_readme_read", *outputs)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(json.loads(Path(directory, "trace-out").read_text()))

    def test_qdrant_command_reports_missing_dependency_without_traceback(self):
        result = self.run_cli("qdrant-rag-recovery-eval")
        self.assertEqual(result.returncode, 2)
        self.assertIn("requires qdrant-client", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
