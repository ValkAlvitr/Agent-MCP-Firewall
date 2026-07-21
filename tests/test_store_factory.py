import unittest
from pathlib import Path
from unittest.mock import patch

from traceguard.store_factory import (
    StoreConfig,
    StoreFactoryError,
    create_store,
    parse_store_config,
)


class StoreFactoryTests(unittest.TestCase):
    def test_empty_environment_defaults_to_sqlite(self) -> None:
        self.assertEqual(
            parse_store_config({}),
            StoreConfig(backend="sqlite", sqlite_path="traceguard.db"),
        )

    def test_postgres_requires_and_retains_explicit_dsn(self) -> None:
        config = parse_store_config(
            {
                "TRACEGUARD_STORE_BACKEND": "postgres",
                "TRACEGUARD_POSTGRES_DSN": "postgresql://service@db/traceguard",
            }
        )
        self.assertEqual(
            config,
            StoreConfig(backend="postgres", postgres_dsn="postgresql://service@db/traceguard"),
        )

    def test_rejects_unknown_backend_without_echoing_value(self) -> None:
        with self.assertRaises(StoreFactoryError) as raised:
            parse_store_config({"TRACEGUARD_STORE_BACKEND": "mysql-secret"})
        self.assertEqual(str(raised.exception), "invalid store backend")
        self.assertNotIn("mysql-secret", str(raised.exception))

    def test_rejects_postgres_without_nonblank_dsn(self) -> None:
        for dsn in ("", "   "):
            with self.subTest(dsn=repr(dsn)), self.assertRaises(StoreFactoryError) as raised:
                parse_store_config(
                    {"TRACEGUARD_STORE_BACKEND": "postgres", "TRACEGUARD_POSTGRES_DSN": dsn}
                )
            self.assertEqual(str(raised.exception), "postgres dsn is required")

    def test_rejects_conflicting_sqlite_and_postgres_settings(self) -> None:
        with self.assertRaises(StoreFactoryError) as raised:
            parse_store_config(
                {
                    "TRACEGUARD_STORE_BACKEND": "sqlite",
                    "TRACEGUARD_SQLITE_PATH": "local.db",
                    "TRACEGUARD_POSTGRES_DSN": "postgresql://service:password@db/traceguard",
                }
            )
        self.assertEqual(str(raised.exception), "conflicting store settings")
        self.assertNotIn("password", str(raised.exception))

    def test_rejects_explicit_default_sqlite_path_with_postgres_settings(self) -> None:
        with self.assertRaises(StoreFactoryError) as raised:
            parse_store_config(
                {
                    "TRACEGUARD_STORE_BACKEND": "postgres",
                    "TRACEGUARD_SQLITE_PATH": "traceguard.db",
                    "TRACEGUARD_POSTGRES_DSN": "postgresql://service@db/traceguard",
                }
            )
        self.assertEqual(str(raised.exception), "conflicting store settings")

    def test_factory_constructs_sqlite_store(self) -> None:
        with patch("traceguard.store_factory.AuditStore") as audit_store:
            create_store(StoreConfig(backend="sqlite", sqlite_path="local.db"))
        audit_store.assert_called_once_with(Path("local.db"))

    def test_postgres_is_unavailable_without_importing_implementation(self) -> None:
        config = StoreConfig(backend="postgres", postgres_dsn="postgresql://service@db/traceguard")
        with self.assertRaises(StoreFactoryError) as raised:
            create_store(config)
        self.assertEqual(str(raised.exception), "store backend unavailable")
        self.assertNotIn("traceguard", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
