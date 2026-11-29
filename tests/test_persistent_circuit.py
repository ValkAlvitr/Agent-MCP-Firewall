import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from traceguard.persistent_circuit import (
    CircuitIdentity, PersistentCircuitStorageError, PersistentCircuitStore, marker_key,
)


class PersistentCircuitIdentityTests(unittest.TestCase):
    def test_identical_canonical_identities_have_same_marker_key(self):
        self.assertEqual(
            marker_key("postgresql://audit-db/traceguard", "stdio://weather-server"),
            marker_key("postgresql://audit-db/traceguard", "stdio://weather-server"),
        )

    def test_changing_database_identity_changes_marker_key(self):
        self.assertNotEqual(
            marker_key("postgresql://audit-db/traceguard", "stdio://weather-server"),
            marker_key("postgresql://other-db/traceguard", "stdio://weather-server"),
        )

    def test_changing_backend_identity_changes_marker_key(self):
        self.assertNotEqual(
            marker_key("postgresql://audit-db/traceguard", "stdio://weather-server"),
            marker_key("postgresql://audit-db/traceguard", "stdio://calendar-server"),
        )

    def test_empty_or_malformed_identities_are_rejected(self):
        for database, backend in (
            ("", "stdio://weather-server"),
            ("postgresql://audit-db/traceguard", ""),
            ("postgresql://audit-db/traceguard", "stdio://weather server"),
            ("postgresql://audit-db/traceguard", "stdio://weather-server\n"),
        ):
            with self.subTest(database=database, backend=backend):
                with self.assertRaises(ValueError):
                    marker_key(database, backend)

    def test_circuit_identity_contains_only_identity_fingerprints(self):
        identity = CircuitIdentity.from_identities(
            "postgresql://audit-db/traceguard", "stdio://weather-server"
        )
        self.assertRegex(identity.database_fingerprint, r"^[0-9a-f]{64}$")
        self.assertRegex(identity.backend_fingerprint, r"^[0-9a-f]{64}$")
        self.assertNotIn("postgresql://", repr(identity))
        self.assertNotIn("stdio://", repr(identity))

    def test_direct_construction_rejects_raw_or_invalid_fingerprints(self):
        invalid_pairs = (
            ("postgresql://audit-db/traceguard", "0" * 64),
            ("0" * 64, "NOT-A-FINGERPRINT"),
            ("0" * 63, "f" * 64),
        )
        for database_fingerprint, backend_fingerprint in invalid_pairs:
            with self.subTest(
                database_fingerprint=database_fingerprint,
                backend_fingerprint=backend_fingerprint,
            ):
                with self.assertRaises(ValueError):
                    CircuitIdentity(database_fingerprint, backend_fingerprint)


class PersistentCircuitStorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.audit = self.root / "audit.sqlite3"
        self.state = self.root / "circuits"
        self.store = PersistentCircuitStore(self.audit, state_dir=self.state)
        self.identity = CircuitIdentity.from_identities("sqlite:///audit", "stdio://weather")

    def test_atomic_marker_creation_and_round_trip(self):
        self.store.mark_open(self.identity, failure_category="timeout", trace_id="trace-1")
        self.assertTrue(self.store.is_open(self.identity))
        marker = next(self.state.glob("*.json"))
        original = marker.read_bytes()
        with self.assertRaises(PersistentCircuitStorageError):
            self.store.mark_open(self.identity, failure_category="other", trace_id="trace-2")
        self.assertEqual(marker.read_bytes(), original)
        self.assertEqual(stat.S_IMODE(marker.stat().st_mode), 0o600)
        self.assertEqual(set(json.loads(marker.read_text())), {
            "schema_version", "marker_key", "database_sha256", "backend_sha256",
            "failure_category", "trace_id", "created_at",
        })
        self.assertFalse(list(self.state.glob("*.tmp")))

    def test_inspect_returns_only_validated_safe_metadata(self):
        self.store.mark_open(self.identity, failure_category="timeout", trace_id="trace-1")
        metadata = self.store.inspect(self.identity)
        self.assertEqual(metadata["failure_category"], "timeout")
        self.assertEqual(metadata["trace_id"], "trace-1")
        self.assertEqual(metadata["database_sha256"], self.identity.database_fingerprint)
        self.assertEqual(metadata["backend_sha256"], self.identity.backend_fingerprint)
        self.assertEqual(len(metadata["marker_key"]), 64)
        self.assertEqual(metadata["generation_sha256"], __import__("hashlib").sha256(
            next(self.state.glob("*.json")).read_bytes()).hexdigest())
        self.assertNotIn("schema_version", metadata)
        self.assertIsNone(self.store.inspect(CircuitIdentity.from_identities("sqlite:///other", "stdio://weather")))
        self.assertEqual(self.store.list_markers(), [metadata])

    def test_clear_requires_exact_marker_key_and_refuses_corruption(self):
        self.store.mark_open(self.identity, failure_category="timeout", trace_id="trace-1")
        metadata = self.store.inspect(self.identity)
        with self.assertRaises(PersistentCircuitStorageError):
            self.store.clear(self.identity, expected_marker_key=metadata["marker_key"][:12],
                             expected_generation_sha256=metadata["generation_sha256"])
        self.assertTrue(self.store.is_open(self.identity))
        result = self.store.clear(self.identity, expected_marker_key=metadata["marker_key"],
                                  expected_generation_sha256=metadata["generation_sha256"])
        self.assertEqual(result, metadata)
        self.assertFalse(self.store.is_open(self.identity))

        self.store.mark_open(self.identity, failure_category="timeout", trace_id="trace-2")
        marker = next(self.state.glob("*.json"))
        marker.write_text("malformed")
        with self.assertRaises(PersistentCircuitStorageError):
            self.store.clear(self.identity, expected_marker_key=metadata["marker_key"],
                             expected_generation_sha256=metadata["generation_sha256"])
        self.assertTrue(marker.exists())

    def test_clear_rejects_marker_generation_changed_after_inspection(self):
        self.store.mark_open(self.identity, failure_category="timeout", trace_id="trace-1")
        inspected = self.store.inspect(self.identity)
        marker = next(self.state.glob("*.json"))
        data = json.loads(marker.read_text())
        data["trace_id"] = "trace-new-generation"
        marker.write_text(json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":")))
        with self.assertRaises(PersistentCircuitStorageError):
            self.store.clear(self.identity, expected_marker_key=inspected["marker_key"],
                             expected_generation_sha256=inspected["generation_sha256"])
        self.assertTrue(marker.exists())

    def test_marker_must_be_regular_owned_private_and_bounded(self):
        self.store.mark_open(self.identity, failure_category="timeout", trace_id="trace-1")
        marker = next(self.state.glob("*.json"))
        marker.chmod(0o644)
        with self.assertRaises(PersistentCircuitStorageError):
            self.store.is_open(self.identity)
        marker.chmod(0o600)
        real_fstat = os.fstat
        bad_owner = os.stat_result((stat.S_IFREG | 0o600, 0, 0, 1, os.getuid()+1, 0, 0, 0, 0, 0))
        with patch("traceguard.persistent_circuit.os.fstat", side_effect=lambda fd: bad_owner if real_fstat(fd).st_ino == marker.stat().st_ino else real_fstat(fd)):
            with self.assertRaises(PersistentCircuitStorageError):
                self.store.is_open(self.identity)
        marker.write_bytes(b" " * 20000)
        with self.assertRaises(PersistentCircuitStorageError):
            self.store.is_open(self.identity)
        marker.unlink()
        marker.mkdir(mode=0o700)
        with self.assertRaises(PersistentCircuitStorageError):
            self.store.is_open(self.identity)

    def test_rejects_bad_directory_owner_or_permissions(self):
        insecure = self.root / "insecure"
        insecure.mkdir(mode=0o755)
        with self.assertRaises(PersistentCircuitStorageError):
            PersistentCircuitStore(self.audit, state_dir=insecure)
        insecure.chmod(0o700)
        with patch("traceguard.persistent_circuit.os.lstat") as mocked:
            mocked.return_value = os.stat_result((stat.S_IFDIR | 0o700, 0, 0, 1, os.getuid()+1, 0, 0, 0, 0, 0))
            with self.assertRaises(PersistentCircuitStorageError):
                PersistentCircuitStore(self.audit, state_dir=insecure)

    def test_rejects_symlink_directory_and_marker(self):
        real = self.root / "real"
        real.mkdir(mode=0o700)
        link = self.root / "link"
        link.symlink_to(real, target_is_directory=True)
        with self.assertRaises(PersistentCircuitStorageError):
            PersistentCircuitStore(self.audit, state_dir=link)
        self.store.mark_open(self.identity, failure_category="timeout", trace_id="trace-1")
        marker = next(self.state.glob("*.json"))
        target = self.root / "target"
        target.write_text(marker.read_text())
        marker.unlink()
        marker.symlink_to(target)
        with self.assertRaises(PersistentCircuitStorageError):
            self.store.is_open(self.identity)

    def test_rejects_malformed_json_schema_and_identity_mismatch(self):
        self.store.mark_open(self.identity, failure_category="timeout", trace_id="trace-1")
        marker = next(self.state.glob("*.json"))
        marker.write_text("{")
        with self.assertRaises(PersistentCircuitStorageError):
            self.store.is_open(self.identity)
        marker.unlink()
        self.store.mark_open(self.identity, failure_category="timeout", trace_id="trace-1")
        marker = next(self.state.glob("*.json"))
        data = json.loads(marker.read_text())
        data["schema_version"] = 999
        marker.write_text(json.dumps(data))
        with self.assertRaises(PersistentCircuitStorageError):
            self.store.is_open(self.identity)
        data["schema_version"] = True
        marker.write_text(json.dumps(data))
        with self.assertRaises(PersistentCircuitStorageError):
            self.store.is_open(self.identity)
        data["schema_version"] = 1
        data["backend_sha256"] = "0" * 64
        marker.write_text(json.dumps(data))
        with self.assertRaises(PersistentCircuitStorageError):
            self.store.is_open(self.identity)

    def test_rejects_duplicate_json_keys(self):
        self.store.mark_open(self.identity, failure_category="timeout", trace_id="trace-1")
        marker = next(self.state.glob("*.json"))
        valid = marker.read_text()
        marker.write_text(valid[:-1] + ',"schema_version":1}')
        with self.assertRaises(PersistentCircuitStorageError):
            self.store.is_open(self.identity)

    def test_rejects_malformed_non_string_and_naive_timestamps(self):
        self.store.mark_open(self.identity, failure_category="timeout", trace_id="trace-1")
        marker = next(self.state.glob("*.json"))
        valid = json.loads(marker.read_text())
        for created_at in ("not-a-timestamp", 123, "2026-11-29T12:00:00"):
            with self.subTest(created_at=created_at):
                data = dict(valid)
                data["created_at"] = created_at
                marker.write_text(json.dumps(data))
                with self.assertRaises(PersistentCircuitStorageError):
                    self.store.is_open(self.identity)

    def test_explicit_directory_allows_memory_audit_store_only(self):
        with self.assertRaises(PersistentCircuitStorageError):
            PersistentCircuitStore(":memory:")
        with patch.dict(os.environ, {"TRACEGUARD_CIRCUIT_DIR": str(self.state)}):
            store = PersistentCircuitStore(":memory:")
            self.assertIsNotNone(store)

    def test_rejects_non_filesystem_database_identity_without_explicit_directory(self):
        with self.assertRaises(PersistentCircuitStorageError):
            PersistentCircuitStore("redis://host/db")

    def test_write_replace_and_fsync_failures_raise_safe_error(self):
        for target in ("_write_all", "_publish", "_fsync_directory"):
            with self.subTest(target=target):
                with patch.object(PersistentCircuitStore, target, side_effect=OSError("sensitive path /secret")):
                    with self.assertRaises(PersistentCircuitStorageError) as caught:
                        self.store.mark_open(self.identity, failure_category="timeout", trace_id="trace-1")
                self.assertNotIn("/secret", str(caught.exception))
                self.assertFalse(self.state.exists() and list(self.state.glob("*.json")))

    def test_marker_file_fsync_failure_raises_safe_error(self):
        with patch("traceguard.persistent_circuit.os.fsync", side_effect=OSError("sensitive path /secret")):
            with self.assertRaises(PersistentCircuitStorageError) as caught:
                self.store.mark_open(self.identity, failure_category="timeout", trace_id="trace-1")
        self.assertNotIn("/secret", str(caught.exception))
        self.assertFalse(list(self.state.glob("*.json")))

    def test_rejects_oversized_marker_values_before_publication(self):
        for category, trace in (("x" * 20000, "trace-1"), ("timeout", "x" * 20000)):
            with self.subTest(category_length=len(category), trace_length=len(trace)):
                with self.assertRaises(PersistentCircuitStorageError):
                    self.store.mark_open(self.identity, failure_category=category, trace_id=trace)
        self.assertFalse(list(self.state.glob("*.json")))
        self.assertFalse(list(self.state.glob(".tmp-*")))


if __name__ == "__main__":
    unittest.main()
