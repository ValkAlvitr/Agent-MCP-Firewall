from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Mapping
from urllib.parse import urlsplit

from traceguard.store import AuditStore


StoreBackend = Literal["sqlite", "postgres"]


class StoreFactoryError(ValueError):
    """Safe configuration or construction failure for a durable store."""


@dataclass(frozen=True)
class StoreConfig:
    backend: StoreBackend
    sqlite_path: str = ""
    postgres_dsn: str = ""
    postgres_password_file: str = ""


def parse_store_config(environ: Mapping[str, str] | None = None) -> StoreConfig:
    values = os.environ if environ is None else environ
    backend = values.get("TRACEGUARD_STORE_BACKEND", "sqlite").strip().lower()
    sqlite_path_explicit = "TRACEGUARD_SQLITE_PATH" in values
    sqlite_path = values.get("TRACEGUARD_SQLITE_PATH", "traceguard.db")
    dsn = values.get("TRACEGUARD_POSTGRES_DSN", "")
    password_file = values.get("TRACEGUARD_POSTGRES_PASSWORD_FILE", "")

    if backend not in {"sqlite", "postgres"}:
        raise StoreFactoryError("invalid store backend")
    if backend == "sqlite":
        if dsn.strip() or password_file.strip():
            raise StoreFactoryError("conflicting store settings")
        if not sqlite_path.strip():
            raise StoreFactoryError("sqlite path is required")
        return StoreConfig(backend="sqlite", sqlite_path=sqlite_path)
    if not dsn.strip():
        raise StoreFactoryError("postgres dsn is required")
    if sqlite_path_explicit:
        raise StoreFactoryError("conflicting store settings")
    if password_file.strip() and urlsplit(dsn).password is not None:
        raise StoreFactoryError("postgres dsn must not contain a password")
    return StoreConfig(backend="postgres", postgres_dsn=dsn, postgres_password_file=password_file)


def create_store(config: StoreConfig | None = None):
    selected = parse_store_config() if config is None else config
    if selected.backend == "sqlite":
        return AuditStore(Path(selected.sqlite_path))
    try:
        from traceguard.postgres_store import PostgresAuditStore, StoreError
    except (ImportError, ModuleNotFoundError) as exc:
        raise StoreFactoryError("store backend unavailable") from exc
    try:
        return PostgresAuditStore(
            selected.postgres_dsn,
            password_file=selected.postgres_password_file or None,
        )
    except (ImportError, ModuleNotFoundError) as exc:
        raise StoreFactoryError("store backend unavailable") from exc
    except StoreError as exc:
        if exc.code == "backend_unavailable":
            raise StoreFactoryError("store backend unavailable") from exc
        raise
