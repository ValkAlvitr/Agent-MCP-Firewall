"""PostgreSQL connection and transaction primitives for TraceGuard."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Callable, Iterator, Any

from traceguard.postgres_schema import StoreMigrationError, apply_migrations


class StoreError(RuntimeError):
    """Safe, stable error category for PostgreSQL store failures."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _default_connect(*args: Any, **kwargs: Any) -> Any:
    import psycopg
    return psycopg.connect(*args, **kwargs)


class PostgresAuditStore:
    def __init__(self, dsn: str, *, connect: Callable[..., Any] | None = None,
                 password_file: str | None = None):
        del password_file  # Credential loading belongs to the factory layer.
        connector = _default_connect if connect is None else connect
        try:
            self._connection = connector(
                dsn, connect_timeout=10, application_name="traceguard"
            )
            if self._connection is None:
                raise RuntimeError("connection factory returned no connection")
            self._connection.autocommit = False
        except (ImportError, ModuleNotFoundError):
            raise
        except StoreError:
            raise
        except Exception as error:
            raise StoreError("backend_unavailable") from error
        self._closed = False

    @contextmanager
    def transaction(self) -> Iterator[Any]:
        if self._closed:
            raise StoreError("operation_failed")
        try:
            cursor = self._connection.cursor()
        except StoreError:
            raise
        except Exception as error:
            raise StoreError("operation_failed") from error
        try:
            yield cursor
        except Exception:
            try:
                self._connection.rollback()
            except Exception:
                pass
            raise
        else:
            try:
                self._connection.commit()
            except Exception as error:
                try:
                    self._connection.rollback()
                except Exception:
                    pass
                raise StoreError("operation_failed") from error
        finally:
            try:
                cursor.close()
            except Exception:
                pass

    def apply_migrations(self) -> None:
        try:
            with self.transaction() as cursor:
                cursor.execute("SELECT pg_advisory_xact_lock(327541)")

                def execute(sql: str) -> None:
                    cursor.execute(sql)

                def read_applied() -> Any:
                    cursor.execute(
                        "SELECT version, sha256 FROM traceguard_schema_migrations "
                        "ORDER BY version"
                    )
                    return cursor.fetchall()

                apply_migrations(
                    execute,
                    read_applied,
                    begin=lambda: None,
                    commit=lambda: None,
                    rollback=lambda: None,
                )
        except StoreMigrationError as error:
            raise StoreError(str(error)) from error
        except StoreError:
            raise
        except Exception as error:
            raise StoreError("operation_failed") from error

    def close(self) -> None:
        if self._closed:
            return
        try:
            self._connection.close()
        except Exception as error:
            raise StoreError("operation_failed") from error
        self._closed = True
