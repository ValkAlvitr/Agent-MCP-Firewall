from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any, Iterable


def write_text_atomic(path: str | Path, text: str) -> None:
    destination = Path(path)
    temporary_path = _stage_text(destination, text)
    try:
        os.replace(temporary_path, destination)
        _fsync_parents((destination,))
    finally:
        _unlink_quietly(temporary_path)


def publish_text_pair_atomic(*entries: tuple[str | Path, str]) -> None:
    destinations = _validated_pair(entries)
    staged: dict[Path, Path] = {}
    backups: dict[Path, Path | None] = {}
    published: list[Path] = []
    try:
        for destination, text in destinations:
            staged[destination] = _stage_text(destination, text)
        for destination, _ in destinations:
            backups[destination] = (
                _stage_bytes(destination, destination.read_bytes())
                if destination.exists()
                else None
            )
        for destination, _ in destinations:
            os.replace(staged[destination], destination)
            published.append(destination)
        _fsync_parents(published)
    except Exception:
        for destination in reversed(published):
            try:
                backup = backups.get(destination)
                if backup is None:
                    destination.unlink(missing_ok=True)
                else:
                    os.replace(backup, destination)
                    backups[destination] = None
            except Exception:
                pass
        try:
            _fsync_parents(published)
        except Exception:
            pass
        raise
    finally:
        for temporary_path in (
            *staged.values(),
            *(backup for backup in backups.values() if backup is not None),
        ):
            _unlink_quietly(temporary_path)


def _validated_pair(
    entries: tuple[tuple[str | Path, str], ...],
) -> tuple[tuple[Path, str], tuple[Path, str]]:
    if len(entries) != 2:
        raise ValueError("Atomic text pair publication requires exactly two entries.")
    destinations = (
        (Path(entries[0][0]), entries[0][1]),
        (Path(entries[1][0]), entries[1][1]),
    )
    if destinations[0][0].resolve() == destinations[1][0].resolve():
        raise ValueError("Atomic text pair destinations must be distinct.")
    return destinations


def _write_text_and_sync(file_handle: Any, text: str) -> None:
    file_handle.write(text)
    file_handle.flush()
    os.fsync(file_handle.fileno())


def _stage_text(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    file_descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(file_descriptor, "w", encoding="utf-8") as file_handle:
            file_descriptor = -1
            _write_text_and_sync(file_handle, text)
        return temporary_path
    except Exception:
        if file_descriptor >= 0:
            os.close(file_descriptor)
        _unlink_quietly(temporary_path)
        raise


def _stage_bytes(path: Path, content: bytes) -> Path:
    file_descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(file_descriptor, "wb") as file_handle:
            file_descriptor = -1
            file_handle.write(content)
            file_handle.flush()
            os.fsync(file_handle.fileno())
        return temporary_path
    except Exception:
        if file_descriptor >= 0:
            os.close(file_descriptor)
        _unlink_quietly(temporary_path)
        raise


def _unlink_quietly(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except Exception:
        pass


def _fsync_parents(paths: Iterable[Path]) -> None:
    parents = {path.parent for path in paths}
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    for parent in parents:
        directory_descriptor = os.open(parent, flags)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
