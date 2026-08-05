import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "scripts" / "create_phase6_release_archive.py"
VERIFIER = ROOT / "scripts" / "verify_phase6_release_archive.py"
SOURCE_COMMIT = "a" * 40
IMAGE_DIGEST = "sha256:" + "b" * 64
COMPOSE_SHA256 = "c" * 64


def write_passing_reports(directory):
    status_path = directory / "phase6-qualification-status.json"
    capacity_path = directory / "gateway-capacity.json"
    status_path.write_text(
        json.dumps({"status": "passed", "release_ready": True}), encoding="utf-8"
    )
    capacity_path.write_text(
        json.dumps(
            {
                "criteria": {
                    "p95_lt_30ms": True,
                    "p99_lt_75ms": True,
                    "error_rate_lt_0_1pct": True,
                    "sustains_target_rps": True,
                }
            }
        ),
        encoding="utf-8",
    )
    return status_path, capacity_path


class Phase6ReleaseArchiveTests(unittest.TestCase):
    def run_generator(self, status_path, capacity_path, output_path, output_option="--output"):
        return subprocess.run(
            [
                sys.executable,
                str(GENERATOR),
                "--source-commit",
                SOURCE_COMMIT,
                "--image-digest",
                IMAGE_DIGEST,
                "--compose-sha256",
                COMPOSE_SHA256,
                "--status-report",
                str(status_path),
                "--capacity-report",
                str(capacity_path),
                output_option,
                str(output_path),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )

    def test_generator_writes_manifest_and_frozen_evidence(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            status_path, capacity_path = write_passing_reports(directory)
            output_path = directory / "release-archive"

            result = self.run_generator(status_path, capacity_path, output_path)

            self.assertEqual(result.returncode, 0, result.stderr)
            manifest = json.loads((output_path / "MANIFEST.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["source_commit"], SOURCE_COMMIT)
            self.assertEqual(manifest["image_digest"], IMAGE_DIGEST)
            for source_path in (status_path, capacity_path):
                copied_path = output_path / "evidence" / source_path.name
                self.assertEqual(copied_path.read_bytes(), source_path.read_bytes())
                self.assertEqual(
                    manifest["evidence"][source_path.name]["sha256"],
                    hashlib.sha256(copied_path.read_bytes()).hexdigest(),
                )
            readme = (output_path / "README.md").read_text(encoding="utf-8").lower()
            self.assertIn("no secrets or personal contacts are included", readme)

    def test_generator_accepts_out_as_output_alias(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            status_path, capacity_path = write_passing_reports(directory)
            output_path = directory / "release-archive"

            result = self.run_generator(
                status_path, capacity_path, output_path, output_option="--out"
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((output_path / "MANIFEST.json").is_file())
            help_result = subprocess.run(
                [sys.executable, str(GENERATOR), "--help"],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertIn("--out OUTPUT", help_result.stdout)

    def test_generator_rejects_status_that_is_not_passed(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            status_path, capacity_path = write_passing_reports(directory)
            status_path.write_text(
                json.dumps({"status": "failed", "release_ready": True}), encoding="utf-8"
            )

            result = self.run_generator(status_path, capacity_path, directory / "release-archive")

            self.assertEqual(result.returncode, 2)
            self.assertIn("status report must have status 'passed'", result.stderr)

    def test_generator_rejects_status_without_release_ready_true(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            status_path, capacity_path = write_passing_reports(directory)
            status_path.write_text(
                json.dumps({"status": "passed", "release_ready": False}), encoding="utf-8"
            )

            result = self.run_generator(status_path, capacity_path, directory / "release-archive")

            self.assertEqual(result.returncode, 2)
            self.assertIn("status report must have status 'passed'", result.stderr)

    def test_generator_rejects_nonpassing_capacity_criteria(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            status_path, capacity_path = write_passing_reports(directory)
            capacity_path.write_text(
                json.dumps({"criteria": {"p95_lt_30ms": False}}), encoding="utf-8"
            )
            output_path = directory / "release-archive"

            result = self.run_generator(status_path, capacity_path, output_path)

            self.assertEqual(result.returncode, 2)
            self.assertIn("capacity report requires true criteria", result.stderr)
            self.assertFalse(output_path.exists())

    def test_generator_rejects_preexisting_output_directory(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            status_path, capacity_path = write_passing_reports(directory)
            output_path = directory / "release-archive"
            output_path.mkdir()

            result = self.run_generator(status_path, capacity_path, output_path)

            self.assertEqual(result.returncode, 2)
            self.assertIn("output directory already exists", result.stderr)

    def test_verifier_rejects_altered_evidence(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            status_path, capacity_path = write_passing_reports(directory)
            output_path = directory / "release-archive"
            generated = self.run_generator(status_path, capacity_path, output_path)
            self.assertEqual(generated.returncode, 0, generated.stderr)

            valid = subprocess.run(
                [sys.executable, str(VERIFIER), str(output_path)],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(valid.returncode, 0, valid.stderr)

            (output_path / "evidence" / "gateway-capacity.json").write_text(
                "{}\n", encoding="utf-8"
            )
            altered = subprocess.run(
                [sys.executable, str(VERIFIER), str(output_path)],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(altered.returncode, 0)
            self.assertIn("sha256 mismatch", altered.stderr)


if __name__ == "__main__":
    unittest.main()
