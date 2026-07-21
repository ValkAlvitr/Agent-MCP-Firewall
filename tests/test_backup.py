import tempfile
import unittest
from pathlib import Path

from traceguard.backup import create_backup, verify_backup


class BackupTests(unittest.TestCase):
    def test_backup_manifest_and_integrity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); source = root / "source.db"; source.write_bytes(b"data")
            manifest = create_backup(source, root, schema_version="v1")
            artifact = root / str(manifest["artifact"]); verified = verify_backup(artifact, root / f"{artifact.name}.json", expected_schema_version="v1")
            self.assertEqual(verified["sha256"], manifest["sha256"])

    def test_tamper_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); source = root / "source.db"; source.write_bytes(b"data")
            manifest = create_backup(source, root, schema_version="v1"); artifact = root / str(manifest["artifact"]); artifact.write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "integrity"):
                verify_backup(artifact, root / f"{artifact.name}.json", expected_schema_version="v1")
