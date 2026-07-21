import unittest
from pathlib import Path
from unittest.mock import patch

from traceguard.store_factory import StoreConfig
from traceguard import cli


class CliStoreFactoryTests(unittest.TestCase):
    def test_cli_has_no_direct_audit_store_construction(self) -> None:
        source = Path("traceguard/cli.py").read_text(encoding="utf-8")
        self.assertNotIn("AuditStore(", source)

    def test_audit_session_passes_explicit_postgres_backend_to_factory(self) -> None:
        store = type("Store", (), {"create_session": lambda *args, **kwargs: "session"})()
        with patch.dict(
            "os.environ",
            {
                "TRACEGUARD_STORE_BACKEND": "postgres",
                "TRACEGUARD_POSTGRES_DSN": "postgresql://service@db/traceguard",
            },
            clear=True,
        ), patch("traceguard.cli.create_store", return_value=store) as create_store:
            cli._audit_session("", kind="test", name="case")

        create_store.assert_called_once_with(
            StoreConfig(backend="postgres", postgres_dsn="postgresql://service@db/traceguard")
        )

    def test_audit_session_keeps_legacy_no_store_default(self) -> None:
        with patch.dict("os.environ", {}, clear=True), patch(
            "traceguard.cli.create_store"
        ) as create_store:
            result = cli._audit_session("", kind="test", name="case")

        self.assertEqual(result, (None, None))
        create_store.assert_not_called()

    def test_audit_session_uses_explicit_sqlite_environment_path_without_cli_path(self) -> None:
        store = type("Store", (), {"create_session": lambda *args, **kwargs: "session"})()
        with patch.dict(
            "os.environ", {"TRACEGUARD_SQLITE_PATH": "configured.db"}, clear=True
        ), patch("traceguard.cli.create_store", return_value=store) as create_store:
            cli._audit_session("", kind="test", name="case")

        create_store.assert_called_once_with(
            StoreConfig(backend="sqlite", sqlite_path="configured.db")
        )

    def test_audit_session_keeps_explicit_sqlite_test_path(self) -> None:
        store = type("Store", (), {"create_session": lambda *args, **kwargs: "session"})()
        with patch.dict("os.environ", {}, clear=True), patch(
            "traceguard.cli.create_store", return_value=store
        ) as create_store:
            cli._audit_session("temporary-test.db", kind="test", name="case")

        create_store.assert_called_once_with(
            StoreConfig(backend="sqlite", sqlite_path="temporary-test.db")
        )


if __name__ == "__main__":
    unittest.main()
