import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ProductCITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.log = self.root / "commands.jsonl"
        self.output = self.root / "release"
        self.env = os.environ.copy()
        self.env["PATH"] = str(self.bin) + os.pathsep + self.env["PATH"]
        self.env["FAKE_CI_LOG"] = str(self.log)
        self.env["REAL_GIT"] = shutil.which("git")
        self.env.pop("TRACEGUARD_TEST_POSTGRES_DSN", None)
        self.env.pop("TRACEGUARD_QDRANT_URL", None)
        self._write_fake(
            "uv",
            "if sys.argv[1:3] == ['run', 'python'] and 'scripts/product_release.py' in sys.argv: os.execv(sys.executable, [sys.executable, *sys.argv[3:]])\n"
            "if sys.argv[1:3] == ['run', 'python'] and '-m' in sys.argv and 'pytest' in sys.argv: sys.exit(19 if os.environ.get('FAKE_FAIL') == 'pytest' else 0)\n"
            "sys.exit(19 if os.environ.get('FAKE_FAIL') == 'uv' else 0)\n",
        )
        self._write_fake(
            "docker",
            "if sys.argv[1:3] == ['buildx', 'build'] and os.environ.get('FAKE_FAIL') == 'build': sys.exit(19)\n"
            "if sys.argv[1:3] == ['image', 'inspect']: print('sha256:' + 'b' * 64)\n"
            "sys.exit(19 if sys.argv[1:2] == ['run'] and os.environ.get('FAKE_FAIL') == 'smoke' else 0)\n",
        )
        self._write_fake(
            "git",
            "if sys.argv[1:2] == ['status']:\n"
            "    status = {'source': ' M synthetic-file', 'report': '?? reports/product-release-existing/'} .get(os.environ.get('FAKE_DIRTY'))\n"
            "    if status: print(status)\n"
            "    sys.exit(0)\n"
            "os.execv(os.environ['REAL_GIT'], [os.environ['REAL_GIT'], *sys.argv[1:]])\n",
        )

    def tearDown(self):
        self.temp.cleanup()

    def _write_fake(self, name, body):
        path = self.bin / name
        path.write_text(
            "#!/usr/bin/env python3\nimport json, os, sys\n"
            "with open(os.environ['FAKE_CI_LOG'], 'a') as out: out.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            + body,
            encoding="utf-8",
        )
        path.chmod(0o755)

    def run_ci(self, *args):
        return subprocess.run(
            ["bash", "scripts/product_ci.sh", "--output", str(self.output), *args],
            cwd=ROOT,
            env=self.env,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_required_gates_run_in_order_and_absent_integration_is_not_run(self):
        result = self.run_ci()

        self.assertEqual(result.returncode, 0, result.stderr + self.log.read_text(encoding="utf-8"))
        commands = [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]
        uv_lock = next(i for i, args in enumerate(commands) if args[:2] == ["lock", "--check"])
        uv_sync = next(i for i, args in enumerate(commands) if args[:2] == ["sync", "--frozen"])
        pytest = next(i for i, args in enumerate(commands) if args[:3] == ["run", "python", "-m"] and "pytest" in args)
        release = next(i for i, args in enumerate(commands) if args[:2] == ["buildx", "build"])
        smoke = next(i for i, args in enumerate(commands) if args[:2] == ["run", "--rm"])
        self.assertLess(uv_lock, uv_sync)
        self.assertLess(uv_sync, pytest)
        self.assertLess(pytest, release)
        self.assertLess(release, smoke)
        self.assertIn("optional_integration=not_run", result.stdout)
        self.assertNotIn("optional_integration=passed", result.stdout)
        self.assertTrue((self.output / "release-manifest.json").is_file())
        environment = json.loads((self.output / "environment.json").read_text(encoding="utf-8"))
        self.assertEqual(environment["schema"], "traceguard.product-ci-environment.v1")
        self.assertEqual(environment["source_revision"], subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip())
        self.assertIn("architecture", environment)
        self.assertIn("docker_compose", environment)

    def test_p1_3_frozen_v1_contract_is_required(self):
        outcome = self.run_ci()
        self.assertEqual(outcome.returncode, 0, outcome.stdout + outcome.stderr)
        commands = [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]
        required_pytest = next(args for args in commands
                               if args[:3] == ["run", "python", "-m"] and "pytest" in args)
        self.assertIn("tests/test_p1_3_frozen_v1.py", required_pytest)
        self.assertIn("tests/test_p1_3_backend_target.py", required_pytest)

    def test_required_failure_stops_before_build(self):
        self.env["FAKE_FAIL"] = "pytest"

        result = self.run_ci()

        self.assertNotEqual(result.returncode, 0)
        commands = [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]
        self.assertFalse(any(args[:2] == ["buildx", "build"] for args in commands))

    def test_dirty_checkout_is_rejected_before_any_release_command(self):
        self.env["FAKE_DIRTY"] = "source"

        result = self.run_ci()

        self.assertEqual(result.returncode, 2, result.stderr + self.log.read_text(encoding="utf-8"))
        self.assertIn("clean source worktree", result.stderr)
        commands = [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(commands), 1)
        self.assertEqual(commands[0], ["status", "--porcelain=v1"])

    def test_existing_release_evidence_directory_does_not_dirty_sources(self):
        self.env["FAKE_DIRTY"] = "report"

        result = self.run_ci()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("optional_integration=not_run", result.stdout)

    def test_integration_mode_requires_both_endpoints_without_echoing_them(self):
        self.env["TRACEGUARD_TEST_POSTGRES_DSN"] = "postgresql://role:secret-value@127.0.0.1/db"

        result = self.run_ci("--with-integration")

        self.assertEqual(result.returncode, 2)
        self.assertIn("TRACEGUARD_QDRANT_URL", result.stderr)
        self.assertNotIn("secret-value", result.stdout + result.stderr)
        self.assertNotIn("127.0.0.1", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()


class TestSourceSignalGate(unittest.TestCase):
    def test_source_signals_suite_is_a_required_gate(self):
        script = (ROOT / "scripts/product_ci.sh").read_text(encoding="utf-8")
        self.assertIn("tests/test_source_signals.py", script)


class TestCorpusAdmissionGate(unittest.TestCase):
    def test_corpus_admission_suite_is_a_required_gate(self):
        script = (ROOT / "scripts/product_ci.sh").read_text(encoding="utf-8")
        self.assertIn("tests/test_p1_3_corpus_admission.py", script)

    def test_corpus_partition_suite_is_a_required_gate(self):
        script = (ROOT / "scripts/product_ci.sh").read_text(encoding="utf-8")
        self.assertIn("tests/test_p1_3_corpus_partition.py", script)


class TestFilesystemDiagnosticGates(unittest.TestCase):
    def test_filesystem_diagnostic_checks_are_required_gates(self):
        script = (ROOT / "scripts/product_ci.sh").read_text(encoding="utf-8")
        source_tests = (ROOT / "tests/test_source_signals.py").read_text(encoding="utf-8")

        self.assertIn("node --test deploy/filesystem-diagnostic/tests/error-classifier.test.mjs", script)
        self.assertIn("docker build", script)
        self.assertIn("deploy/filesystem-diagnostic/Dockerfile", script)
        self.assertIn("tests/test_agent_mcp.py", script)
        self.assertIn("tests/test_source_signals.py", script)
        self.assertIn("def test_diagnostic_support_entry_is_exact_and_bound", source_tests)
        self.assertIn("def test_diagnostic_case_proof_is_content_free_and_correlated", source_tests)
        self.assertIn("run_diagnostic_acceptance(binding, diagnostic_manifest)",
                      (ROOT / "scripts/check_p1_3_source_signals.py").read_text(encoding="utf-8"))


def test_read_error_contracts_are_required_gates():
    script=(ROOT/'scripts/product_ci.sh').read_text()
    required=script.split('uv run python -m pytest -q',1)[1].split('uv run python scripts/check_runtime_context.py',1)[0]
    for name in ('test_tool_errors.py','test_read_error_evidence.py','test_p1_3_frozen_v2.py',
                 'test_p1_3_read_error_acceptance.py'):
        assert 'tests/'+name in required
