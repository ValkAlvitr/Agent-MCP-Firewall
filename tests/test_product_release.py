import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ProductReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.docker_log = self.root / "docker-args.jsonl"
        self.bin = self.root / "bin"
        self.bin.mkdir()
        docker = self.bin / "docker"
        docker.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, pathlib, sys\n"
            "context = pathlib.Path(sys.argv[-1]) if sys.argv[1:3] == ['buildx', 'build'] else None\n"
            "record = {'args': sys.argv[1:], 'context_is_snapshot': bool(context and context.is_dir() and context.resolve() != pathlib.Path.cwd().resolve() and (context / 'Dockerfile').is_file())}\n"
            "with open(os.environ['FAKE_DOCKER_LOG'], 'a') as out: out.write(json.dumps(record) + '\\n')\n"
            "if os.environ.get('FAKE_DOCKER_BUILD_FAIL') and sys.argv[1:3] == ['buildx', 'build']: sys.exit(17)\n"
            "if sys.argv[1:3] == ['image', 'inspect']: print(os.environ.get('FAKE_DOCKER_IMAGE_ID', 'sha256:' + 'a' * 64))\n",
            encoding="utf-8",
        )
        docker.chmod(0o755)
        self.output = self.root / "release"
        self.env = os.environ.copy()
        self.env["PATH"] = str(self.bin) + os.pathsep + self.env["PATH"]
        self.env["FAKE_DOCKER_LOG"] = str(self.docker_log)
        self.env["FAKE_DOCKER_IMAGE_ID"] = "sha256:" + "a" * 64
        self.env["RELEASE_TEST_SECRET"] = "release-test-secret-must-not-appear"

    def tearDown(self):
        self.temp.cleanup()

    def run_release(self, *args):
        return subprocess.run(
            [sys.executable, "scripts/product_release.py", "build", "--tag", "traceguard:test", "--output", str(self.output), *args],
            cwd=ROOT,
            env=self.env,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_build_writes_secret_free_release_manifest_from_source_inputs(self):
        result = self.run_release()

        self.assertEqual(result.returncode, 0, result.stderr)
        manifest_path = self.output / "release-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema"], "traceguard.release.v1")
        self.assertEqual(manifest["git_commit"], subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip())
        self.assertEqual(manifest["git_tree"], subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=ROOT, text=True).strip())
        self.assertEqual(manifest["application_version"], "0.1.0")
        self.assertEqual(manifest["tag"], "traceguard:test")
        self.assertEqual(manifest["image_id"], self.env["FAKE_DOCKER_IMAGE_ID"])
        self.assertRegex(manifest["image_id"], r"^sha256:[0-9a-f]{64}$")
        for key, path in (("lock_sha256", ROOT / "uv.lock"), ("policy_sha256", ROOT / "policies/default.yaml")):
            self.assertEqual(manifest[key], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(manifest["policy_version"], f"content-sha256:{manifest['policy_sha256']}")
        self.assertRegex(manifest["created_at"], r"^\d{4}-\d\d-\d\dT.*\+00:00$")
        self.assertIn("linux/", manifest["platform"])
        self.assertNotIn(self.env["RELEASE_TEST_SECRET"], manifest_path.read_text(encoding="utf-8"))

        calls = [json.loads(line) for line in self.docker_log.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(calls[0]["context_is_snapshot"])
        self.assertEqual(calls[0]["args"][:2], ["buildx", "build"])
        self.assertIn("--load", calls[0]["args"])
        self.assertIn("TRACEGUARD_APPLICATION_VERSION=0.1.0", calls[0]["args"])
        self.assertIn(f"TRACEGUARD_POLICY_VERSION={manifest['policy_version']}", calls[0]["args"])
        self.assertEqual(calls[1]["args"][:2], ["image", "inspect"])

    def test_dockerfile_labels_application_and_content_addressed_policy_versions(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")

        self.assertIn("org.opencontainers.image.version=", dockerfile)
        self.assertIn("com.traceguard.policy-version=", dockerfile)

    def test_build_failure_does_not_write_a_manifest(self):
        self.env["FAKE_DOCKER_BUILD_FAIL"] = "1"

        result = self.run_release()

        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.output / "release-manifest.json").exists())

    def test_invalid_docker_image_id_is_rejected(self):
        self.env["FAKE_DOCKER_IMAGE_ID"] = "not-an-image-digest"

        result = self.run_release()

        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.output / "release-manifest.json").exists())


if __name__ == "__main__":
    unittest.main()
