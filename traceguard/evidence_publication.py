from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path
from typing import Any, Iterable


class EvidencePublicationError(RuntimeError):
    _MESSAGES = {
        "rollback_failed": "Evidence publication failed and automatic rollback was incomplete.",
        "cleanup_failed": "Evidence publication succeeded but cleanup failed.",
        "fsync_failed": "Evidence publication failed and rollback durability could not be confirmed.",
    }

    def __init__(
        self,
        stage_code: str,
        *,
        related_stage_codes: tuple[str, ...] = (),
        errors: tuple[Exception, ...] = (),
        recovery_hints: tuple[str, ...] = (),
    ) -> None:
        super().__init__(self._MESSAGES[stage_code])
        self.stage_code = stage_code
        self.related_stage_codes = related_stage_codes
        self.errors = errors
        self.recovery_hints = recovery_hints


def write_text_atomic(path: str | Path, text: str) -> None:
    destination = Path(path)
    created_directories = _ensure_parent(destination.parent)
    durability_directories = _durability_directories(created_directories)
    try:
        temporary_path = _stage_text(destination, text)
    except Exception:
        _fsync_parents_quietly((destination,), durability_directories)
        raise
    try:
        os.replace(temporary_path, destination)
    except Exception:
        _unlink_quietly(temporary_path)
        _fsync_parents_quietly((destination,), durability_directories)
        raise
    cleanup_error = _cleanup_paths((temporary_path,))
    fsync_error: Exception | None = None
    try:
        _fsync_parents((destination,), durability_directories)
    except Exception as exc:
        fsync_error = exc
    _raise_finalization_errors(cleanup_error, fsync_error)


def publish_text_pair_atomic(*entries: tuple[str | Path, str]) -> None:
    destinations = _validated_pair(entries)
    _validate_supported_destinations(destinations)
    staged: dict[Path, Path] = {}
    backups: dict[Path, Path | None] = {}
    backup_containers: list[Path] = []
    published_owned: dict[Path, tuple[int, int]] = {}
    affected: list[Path] = []
    durability_directories: set[Path] = set()
    try:
        for destination, text in destinations:
            affected.append(destination)
            created_directories = _ensure_parent(destination.parent)
            durability_directories.update(_durability_directories(created_directories))
            staged[destination] = _stage_text(destination, text)
        for destination, _ in destinations:
            if _lexists(destination):
                container, backup = _create_backup_container(destination)
                backup_containers.append(container)
                os.replace(destination, backup)
                backups[destination] = backup
                mode = backup.lstat().st_mode
                if not (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
                    raise ValueError("Atomic text destination changed to an unsupported type.")
            else:
                backups[destination] = None
        for destination, _ in destinations:
            if backups[destination] is None:
                staged_stat = staged[destination].lstat()
                try:
                    os.link(
                        staged[destination],
                        destination,
                        follow_symlinks=False,
                    )
                except FileExistsError:
                    raise FileExistsError(
                        "Atomic text destination appeared during publication."
                    ) from None
                published_owned[destination] = (
                    staged_stat.st_dev,
                    staged_stat.st_ino,
                )
            else:
                os.replace(staged[destination], destination)
    except Exception as primary_error:
        recovery_containers: set[Path] = set()
        recovery_destination_indexes: set[int] = set()
        rollback_errors: list[Exception] = []
        for destination_index in range(len(destinations) - 1, -1, -1):
            destination = destinations[destination_index][0]
            if destination not in backups:
                continue
            try:
                backup = backups[destination]
                if backup is None:
                    if destination in published_owned:
                        try:
                            current_stat = destination.lstat()
                        except FileNotFoundError:
                            pass
                        else:
                            current_identity = (
                                current_stat.st_dev,
                                current_stat.st_ino,
                            )
                            if current_identity == published_owned[destination]:
                                destination.unlink()
                else:
                    os.replace(backup, destination)
                    backups[destination] = None
            except Exception as rollback_error:
                rollback_errors.append(rollback_error)
                backup = backups[destination]
                if backup is not None:
                    recovery_containers.add(backup.parent)
                    recovery_destination_indexes.add(destination_index)
        _cleanup_paths_quietly(staged.values())
        _cleanup_backup_containers_quietly(
            container for container in backup_containers if container not in recovery_containers
        )
        rollback_fsync_error: Exception | None = None
        try:
            _fsync_parents(affected, durability_directories | recovery_containers)
        except Exception as exc:
            rollback_fsync_error = exc
        if rollback_errors:
            related_stage_codes = (
                ("fsync_failed",) if rollback_fsync_error is not None else ()
            )
            recovery_hints = tuple(
                "Original retained in mode-0700 sibling recovery container "
                f"for destination index {destination_index}."
                for destination_index in sorted(recovery_destination_indexes)
            )
            recovery_error = EvidencePublicationError(
                "rollback_failed",
                related_stage_codes=related_stage_codes,
                errors=tuple(rollback_errors)
                + ((rollback_fsync_error,) if rollback_fsync_error is not None else ()),
                recovery_hints=recovery_hints,
            )
            raise primary_error from recovery_error
        if rollback_fsync_error is not None:
            raise primary_error from EvidencePublicationError(
                "fsync_failed", errors=(rollback_fsync_error,)
            )
        raise
    cleanup_error = _cleanup_paths(staged.values())
    container_error = _cleanup_backup_containers(backup_containers)
    first_cleanup_error = cleanup_error or container_error
    fsync_error: Exception | None = None
    try:
        _fsync_parents(affected, durability_directories)
    except Exception as exc:
        fsync_error = exc
    _raise_finalization_errors(first_cleanup_error, fsync_error)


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
) -> None:
    for destination, _ in destinations:
        try:
            mode = destination.lstat().st_mode
        except FileNotFoundError:
            continue
        if not (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
            raise ValueError(f"Atomic text destination has unsupported type: {destination}")


def _write_text_and_sync(file_handle: Any, text: str) -> None:
    file_handle.write(text)
    file_handle.flush()
    os.fsync(file_handle.fileno())


def _ensure_parent(parent: Path) -> set[Path]:
    missing: list[Path] = []
    current = parent
    while not current.exists():
        missing.append(current)
        current = current.parent
    parent.mkdir(parents=True, exist_ok=True)
    return set(missing)


def _durability_directories(created_directories: Iterable[Path]) -> set[Path]:
    directories: set[Path] = set()
    for directory in created_directories:
        directories.add(directory)
        directories.add(directory.parent)
    return directories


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


def _create_backup_container(path: Path) -> tuple[Path, Path]:
    container = Path(
        tempfile.mkdtemp(
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".backup",
        )
    )
    try:
        os.chmod(container, 0o700, follow_symlinks=False)
        mode = container.lstat().st_mode
        if not stat.S_ISDIR(mode) or stat.S_IMODE(mode) != 0o700:
            raise OSError("Evidence backup container is not private.")
        return container, container / "original"
    except Exception:
        try:
            container.rmdir()
        except Exception:
            pass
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


def _cleanup_backup_containers(containers: Iterable[Path]) -> Exception | None:
    first_error: Exception | None = None
    for container in containers:
        try:
            (container / "original").unlink(missing_ok=True)
        except Exception as exc:
            if first_error is None:
                first_error = exc
        try:
            container.rmdir()
        except Exception as exc:
            if first_error is None:
                first_error = exc
    return first_error


def _cleanup_backup_containers_quietly(containers: Iterable[Path]) -> None:
    _cleanup_backup_containers(containers)


def _raise_finalization_errors(
    cleanup_error: Exception | None, fsync_error: Exception | None
) -> None:
    if cleanup_error is not None and fsync_error is not None:
        raise EvidencePublicationError(
            "cleanup_failed",
            related_stage_codes=("fsync_failed",),
            errors=(cleanup_error, fsync_error),
        ) from None
    if fsync_error is not None:
        raise fsync_error
    if cleanup_error is not None:
        raise cleanup_error


def _fsync_parents(
    paths: Iterable[Path], extra_directories: Iterable[Path] = ()
) -> None:
    parents = {path.parent for path in paths}
    parents.update(extra_directories)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    first_error: Exception | None = None
    for parent in sorted(parents, key=lambda path: len(path.parts), reverse=True):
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


def _fsync_parents_quietly(
    paths: Iterable[Path], extra_directories: Iterable[Path] = ()
) -> None:
    try:
        _fsync_parents(paths, extra_directories)
    except Exception:
        pass
