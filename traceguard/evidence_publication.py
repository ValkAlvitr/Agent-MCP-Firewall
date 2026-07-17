from __future__ import annotations

import ctypes
import errno
import os
import stat
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable


class EvidencePublicationError(RuntimeError):
    _MESSAGES = {
        "rollback_failed": "Evidence publication failed and automatic rollback was incomplete.",
        "cleanup_failed": "Evidence publication succeeded but cleanup failed.",
        "fsync_failed": "Evidence publication failed and rollback durability could not be confirmed.",
        "link_failed": "Evidence publication could not create a destination link.",
        "source_binding_failed": "Evidence publication source identity changed unexpectedly.",
        "atomic_noreplace_failed": "Atomic no-replace evidence move failed.",
        "atomic_noreplace_unavailable": "Atomic no-replace evidence moves are unavailable.",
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


@dataclass(frozen=True)
class _StagedText:
    path: Path
    identity: tuple[int, int]


@dataclass(frozen=True)
class _PublicationOwnership:
    identity: tuple[int, int]
    validated: bool


def write_text_atomic(path: str | Path, text: str) -> None:
    _publish_text_entries(((Path(path), text),))


def publish_text_pair_atomic(*entries: tuple[str | Path, str]) -> None:
    _publish_text_entries(_validated_pair(entries))


def _publish_text_entries(entries: tuple[tuple[Path, str], ...]) -> None:
    destinations, durability_directories = _bind_destinations(entries)
    _validate_supported_destinations(destinations)
    staged: dict[Path, _StagedText] = {}
    sources: dict[Path, Path] = {}
    expected_identities: dict[Path, tuple[int, int]] = {}
    backups: dict[Path, Path | None] = {}
    backup_containers: list[Path] = []
    source_containers: list[Path] = []
    quarantine_containers: list[Path] = []
    published_owned: dict[Path, _PublicationOwnership] = {}
    affected = [destination for destination, _ in destinations]
    try:
        for destination, text in destinations:
            staged[destination] = _stage_text(destination, text)
        for destination, _ in destinations:
            expected_identities[destination] = staged[destination].identity
            source_container = _create_private_container(destination, ".source")
            source_containers.append(source_container)
            source = source_container / "original"
            os.replace(staged[destination].path, source)
            sources[destination] = source
            try:
                source_stat = source.lstat()
            except Exception as source_error:
                raise EvidencePublicationError(
                    "source_binding_failed", errors=(source_error,)
                ) from None
            if (
                not stat.S_ISREG(source_stat.st_mode)
                or stat.S_IMODE(source_stat.st_mode) != 0o600
                or (source_stat.st_dev, source_stat.st_ino)
                != expected_identities[destination]
            ):
                raise EvidencePublicationError("source_binding_failed")
        _preflight_atomic_noreplace(destination for destination, _ in destinations)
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
                try:
                    _rename_noreplace(sources[destination], destination)
                except EvidencePublicationError:
                    raise
                published_owned[destination] = _PublicationOwnership(
                    expected_identities[destination], False
                )
                destination_stat = destination.lstat()
                destination_identity = (
                    destination_stat.st_dev,
                    destination_stat.st_ino,
                )
                if (
                    not stat.S_ISREG(destination_stat.st_mode)
                    or stat.S_IMODE(destination_stat.st_mode) != 0o600
                    or destination_identity != expected_identities[destination]
                ):
                    raise EvidencePublicationError("source_binding_failed")
                published_owned[destination] = _PublicationOwnership(
                    expected_identities[destination], True
                )
            else:
                os.replace(sources[destination], destination)
                published_owned[destination] = _PublicationOwnership(
                    expected_identities[destination], False
                )
                destination_stat = destination.lstat()
                destination_identity = (
                    destination_stat.st_dev,
                    destination_stat.st_ino,
                )
                if (
                    not stat.S_ISREG(destination_stat.st_mode)
                    or stat.S_IMODE(destination_stat.st_mode) != 0o600
                    or destination_identity != expected_identities[destination]
                ):
                    raise EvidencePublicationError("source_binding_failed")
                published_owned[destination] = _PublicationOwnership(
                    expected_identities[destination], True
                )
    except Exception as primary_error:
        recovery_containers: set[Path] = set()
        original_recovery_indexes: set[int] = set()
        external_recovery_indexes: set[int] = set()
        rollback_errors: list[Exception] = []
        for destination_index in range(len(destinations) - 1, -1, -1):
            destination = destinations[destination_index][0]
            if destination not in backups:
                continue
            if destination in published_owned:
                ownership = published_owned[destination]
                try:
                    quarantine = _create_private_container(destination, ".backup")
                    quarantine_containers.append(quarantine)
                    quarantined_entry = quarantine / "original"
                    recovery_containers.add(quarantine)
                    external_recovery_indexes.add(destination_index)
                    try:
                        os.replace(destination, quarantined_entry)
                    except FileNotFoundError:
                        recovery_containers.discard(quarantine)
                        external_recovery_indexes.discard(destination_index)
                    except Exception:
                        recovery_containers.discard(quarantine)
                        external_recovery_indexes.discard(destination_index)
                        raise
                    else:
                        quarantined_stat = quarantined_entry.lstat()
                        if (
                            stat.S_ISREG(quarantined_stat.st_mode)
                            and stat.S_IMODE(quarantined_stat.st_mode) == 0o600
                            and (
                                quarantined_stat.st_dev,
                                quarantined_stat.st_ino,
                            )
                            == ownership.identity
                        ):
                            quarantined_entry.unlink()
                            recovery_containers.discard(quarantine)
                            external_recovery_indexes.discard(destination_index)
                        elif not ownership.validated:
                            rollback_errors.append(
                                EvidencePublicationError("source_binding_failed")
                            )
                        else:
                            _rename_noreplace(quarantined_entry, destination)
                            recovery_containers.discard(quarantine)
                            external_recovery_indexes.discard(destination_index)
                except Exception as quarantine_error:
                    rollback_errors.append(quarantine_error)

            backup = backups[destination]
            if backup is not None:
                try:
                    _rename_noreplace(backup, destination)
                    backups[destination] = None
                except Exception as restore_error:
                    rollback_errors.append(restore_error)
                    recovery_containers.add(backup.parent)
                    original_recovery_indexes.add(destination_index)
        _cleanup_paths_quietly(stage.path for stage in staged.values())
        _cleanup_backup_containers_quietly(
            container
            for container in (
                *backup_containers,
                *source_containers,
                *quarantine_containers,
            )
            if container not in recovery_containers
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
                for destination_index in sorted(original_recovery_indexes)
            ) + tuple(
                "External entry retained in mode-0700 sibling recovery container "
                f"for destination index {destination_index}."
                for destination_index in sorted(external_recovery_indexes)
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
    cleanup_error = _cleanup_paths(stage.path for stage in staged.values())
    container_error = _cleanup_backup_containers(
        (*backup_containers, *source_containers, *quarantine_containers)
    )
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


def _bind_destinations(
    entries: tuple[tuple[Path, str], ...],
) -> tuple[tuple[tuple[Path, str], ...], set[Path]]:
    bound: list[tuple[Path, str]] = []
    durability_directories: set[Path] = set()
    try:
        for destination, text in entries:
            created_directories = _ensure_parent(destination.parent)
            bound_parent = destination.parent.resolve(strict=True)
            bound.append((bound_parent / destination.name, text))
            for created_directory in created_directories:
                actual_directory = created_directory.resolve(strict=True)
                durability_directories.update(
                    _durability_directories((actual_directory,))
                )
    except Exception as binding_error:
        raise EvidencePublicationError(
            "source_binding_failed", errors=(binding_error,)
        ) from None
    destinations = tuple(bound)
    if len({destination for destination, _ in destinations}) != len(destinations):
        raise ValueError("Atomic text destinations must be distinct.")
    return destinations, durability_directories


def _validate_supported_destinations(
    destinations: tuple[tuple[Path, str], ...],
) -> None:
    for destination, _ in destinations:
        try:
            mode = destination.lstat().st_mode
        except FileNotFoundError:
            continue
        if not (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
            raise ValueError("Atomic text destination has unsupported type.")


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


def _stage_text(path: Path, text: str) -> _StagedText:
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
            staged_stat = os.fstat(file_handle.fileno())
            if (
                not stat.S_ISREG(staged_stat.st_mode)
                or stat.S_IMODE(staged_stat.st_mode) != 0o600
            ):
                raise EvidencePublicationError("source_binding_failed")
            staged_identity = (staged_stat.st_dev, staged_stat.st_ino)
        return _StagedText(temporary_path, staged_identity)
    except Exception:
        if file_descriptor >= 0:
            os.close(file_descriptor)
        _unlink_quietly(temporary_path)
        raise


def _create_backup_container(path: Path) -> tuple[Path, Path]:
    container = _create_private_container(path, ".backup")
    return container, container / "original"


def _create_private_container(path: Path, suffix: str) -> Path:
    container = Path(
        tempfile.mkdtemp(
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=suffix,
        )
    )
    try:
        os.chmod(container, 0o700, follow_symlinks=False)
        mode = container.lstat().st_mode
        if not stat.S_ISDIR(mode) or stat.S_IMODE(mode) != 0o700:
            raise OSError("Evidence backup container is not private.")
        return container
    except Exception:
        try:
            container.rmdir()
        except Exception:
            pass
        raise


def _path_identity(path: Path) -> tuple[int, int]:
    path_stat = path.lstat()
    return path_stat.st_dev, path_stat.st_ino


def _rename_noreplace(source: Path, destination: Path) -> None:
    if sys.platform != "linux":
        raise EvidencePublicationError("atomic_noreplace_unavailable")
    renameat2 = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    if renameat2 is None:
        raise EvidencePublicationError("atomic_noreplace_unavailable")
    renameat2.argtypes = (
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    )
    renameat2.restype = ctypes.c_int
    result = renameat2(
        -100,
        os.fsencode(source),
        -100,
        os.fsencode(destination),
        1,
    )
    if result == 0:
        return
    error_number = ctypes.get_errno()
    underlying = OSError(error_number, os.strerror(error_number))
    if error_number in {errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP, errno.EPERM}:
        raise EvidencePublicationError(
            "atomic_noreplace_unavailable", errors=(underlying,)
        ) from None
    raise EvidencePublicationError(
        "atomic_noreplace_failed", errors=(underlying,)
    ) from None


def _preflight_atomic_noreplace(destinations: Iterable[Path]) -> None:
    parents = {destination.parent.resolve() for destination in destinations}
    for parent in parents:
        probe_paths: list[Path] = []
        open_descriptors: list[int] = []
        primary_error: Exception | None = None
        try:
            source_descriptor, source_name = tempfile.mkstemp(
                dir=parent,
                prefix=".evidence-noreplace-",
                suffix=".probe",
            )
            source = Path(source_name)
            probe_paths.append(source)
            open_descriptors.append(source_descriptor)
            os.close(source_descriptor)
            open_descriptors.remove(source_descriptor)

            destination_descriptor, destination_name = tempfile.mkstemp(
                dir=parent,
                prefix=".evidence-noreplace-",
                suffix=".probe",
            )
            probe_destination = Path(destination_name)
            probe_paths.append(probe_destination)
            open_descriptors.append(destination_descriptor)
            os.close(destination_descriptor)
            open_descriptors.remove(destination_descriptor)
            probe_destination.unlink()
            _rename_noreplace(source, probe_destination)
        except Exception as exc:
            primary_error = (
                exc
                if isinstance(exc, EvidencePublicationError)
                else EvidencePublicationError("atomic_noreplace_failed", errors=(exc,))
            )

        for descriptor in open_descriptors:
            try:
                os.close(descriptor)
            except Exception:
                pass

        cleanup_error = _cleanup_paths(probe_paths)
        fsync_error: Exception | None = None
        try:
            _fsync_parents((parent / ".evidence-noreplace-probe",))
        except Exception as exc:
            fsync_error = exc

        if primary_error is not None:
            if cleanup_error is not None or fsync_error is not None:
                finalization_error = EvidencePublicationError(
                    "cleanup_failed",
                    related_stage_codes=(
                        ("fsync_failed",) if fsync_error is not None else ()
                    ),
                    errors=(
                        ((cleanup_error,) if cleanup_error is not None else ())
                        + ((fsync_error,) if fsync_error is not None else ())
                    ),
                )
                raise primary_error from finalization_error
            raise primary_error
        if cleanup_error is not None or fsync_error is not None:
            stage_code = "cleanup_failed" if cleanup_error is not None else "fsync_failed"
            raise EvidencePublicationError(
                stage_code,
                related_stage_codes=(
                    ("fsync_failed",)
                    if cleanup_error is not None and fsync_error is not None
                    else ()
                ),
                errors=(
                    ((cleanup_error,) if cleanup_error is not None else ())
                    + ((fsync_error,) if fsync_error is not None else ())
                ),
            ) from None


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
