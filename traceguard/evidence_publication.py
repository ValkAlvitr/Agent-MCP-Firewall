from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path
from typing import Any, Iterable


def write_text_atomic(path: str | Path, text: str) -> None:
    destination = Path(path)
    try:
        temporary_path = _stage_text(destination, text)
    except Exception:
        _fsync_parents_quietly((destination,))
        raise
    try:
        os.replace(temporary_path, destination)
    except Exception:
        _unlink_quietly(temporary_path)
        _fsync_parents_quietly((destination,))
        raise
    cleanup_error = _cleanup_paths((temporary_path,))
    _fsync_parents((destination,))
    if cleanup_error is not None:
        raise cleanup_error


def publish_text_pair_atomic(*entries: tuple[str | Path, str]) -> None:
    destinations = _validated_pair(entries)
    original_modes = _validate_supported_destinations(destinations)
    staged: dict[Path, Path] = {}
    backups: dict[Path, Path | None] = {}
    secured_backups: set[Path] = set()
    backup_candidates: list[Path] = []
    affected: list[Path] = []
    try:
        for destination, text in destinations:
            affected.append(destination)
            staged[destination] = _stage_text(destination, text)
        for destination, _ in destinations:
            if _lexists(destination):
                backup = _reserve_backup(destination)
                backup_candidates.append(backup)
                os.replace(destination, backup)
                backups[destination] = backup
                original_mode = original_modes.get(destination)
                if original_mode is not None and stat.S_ISREG(original_mode):
                    os.chmod(backup, 0o600, follow_symlinks=False)
                    secured_backups.add(destination)
            else:
                backups[destination] = None
        for destination, _ in destinations:
            os.replace(staged[destination], destination)
    except Exception:
        for destination, _ in reversed(destinations):
            if destination not in backups:
                continue
            try:
                backup = backups[destination]
                if backup is None:
                    destination.unlink(missing_ok=True)
                else:
                    if destination in secured_backups:
                        os.chmod(
                            backup,
                            stat.S_IMODE(original_modes[destination]),
                            follow_symlinks=False,
                        )
                    os.replace(backup, destination)
                    backups[destination] = None
            except Exception:
                pass
        _cleanup_paths_quietly((*staged.values(), *backup_candidates))
        _fsync_parents_quietly(affected)
        raise
    cleanup_error = _cleanup_paths((*staged.values(), *backup_candidates))
    _fsync_parents(affected)
    if cleanup_error is not None:
        raise cleanup_error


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


def _validate_supported_destinations(
    destinations: tuple[tuple[Path, str], tuple[Path, str]],
) -> dict[Path, int]:
    original_modes: dict[Path, int] = {}
    for destination, _ in destinations:
        try:
            mode = destination.lstat().st_mode
        except FileNotFoundError:
            continue
        if not (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
            raise ValueError(f"Atomic text destination has unsupported type: {destination}")
        original_modes[destination] = mode
    return original_modes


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


def _reserve_backup(path: Path) -> Path:
    file_descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    temporary_path = Path(temporary_name)
    try:
        os.close(file_descriptor)
        return temporary_path
    except Exception:
        _unlink_quietly(temporary_path)
        raise


def _lexists(path: Path) -> bool:
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _unlink_quietly(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except Exception:
        pass


def _cleanup_paths(paths: Iterable[Path]) -> Exception | None:
    first_error: Exception | None = None
    for path in paths:
        try:
            path.unlink(missing_ok=True)
        except Exception as exc:
            if first_error is None:
                first_error = exc
    return first_error


def _cleanup_paths_quietly(paths: Iterable[Path]) -> None:
    _cleanup_paths(paths)


def _fsync_parents(paths: Iterable[Path]) -> None:
    parents = {path.parent for path in paths}
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    first_error: Exception | None = None
    for parent in parents:
        directory_descriptor: int | None = None
        try:
            directory_descriptor = os.open(parent, flags)
            os.fsync(directory_descriptor)
        except Exception as exc:
            if first_error is None:
                first_error = exc
        if directory_descriptor is not None:
            try:
                os.close(directory_descriptor)
            except Exception as exc:
                if first_error is None:
                    first_error = exc
    if first_error is not None:
        raise first_error


def _fsync_parents_quietly(paths: Iterable[Path]) -> None:
    try:
        _fsync_parents(paths)
    except Exception:
        pass
