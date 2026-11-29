import unittest

from traceguard.persistent_circuit import CircuitIdentity, marker_key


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


if __name__ == "__main__":
    unittest.main()
