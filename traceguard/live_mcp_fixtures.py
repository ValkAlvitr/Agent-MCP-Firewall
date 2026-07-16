from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Iterator

from traceguard.policy_provenance import sha256_json


@dataclass(frozen=True)
class SQLiteFixture:
    path: Path
    baseline: str

    def snapshot(self) -> str:
        with sqlite3.connect(self.path) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(
                "SELECT id, title, status FROM issues ORDER BY id"
            ).fetchall()
        return sha256_json([dict(row) for row in rows])


@contextmanager
def sqlite_fixture() -> Iterator[SQLiteFixture]:
    temporary = TemporaryDirectory(prefix="traceguard-live-sqlite-")
    try:
        directory = temporary.name
        path = Path(directory) / "issues.sqlite3"
        with sqlite3.connect(path) as connection:
            connection.execute(
                "CREATE TABLE issues (id INTEGER PRIMARY KEY, title TEXT NOT NULL, status TEXT NOT NULL)"
            )
            connection.executemany(
                "INSERT INTO issues (id, title, status) VALUES (?, ?, ?)",
                [
                    (1, "Login failure", "open"),
                    (2, "Docs typo", "closed"),
                ],
            )
        fixture = SQLiteFixture(path=path, baseline="")
        yield SQLiteFixture(path=path, baseline=fixture.snapshot())
    finally:
        temporary.cleanup()
