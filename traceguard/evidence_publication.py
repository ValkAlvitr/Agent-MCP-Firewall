from __future__ import annotations

import ctypes
import errno
import os
import secrets
import stat
import sys
from dataclasses import dataclass, field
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
    name: str
    identity: tuple[int, int]


@dataclass(frozen=True)
class _PublicationOwnership:
    identity: tuple[int, int]
    validated: bool


@dataclass(eq=False)
class _BoundParent:
    path: Path
    descriptor: int
    identity: tuple[int, int]
    container_descriptors: set[int] = field(default_factory=set)


@dataclass(frozen=True)
class _BoundDestination:
    parent: _BoundParent
    name: str
    text: str


@dataclass(eq=False)
class _PrivateContainer:
    parent: _BoundParent
    name: str
    descriptor: int


def write_text_atomic(path: str | Path, text: str) -> None:
    _publish_text_entries(((Path(path), text),))


def publish_text_pair_atomic(*entries: tuple[str | Path, str]) -> None:
    _publish_text_entries(_validated_pair(entries))


def _publish_text_entries(entries: tuple[tuple[Path, str], ...]) -> None:
    destinations, durability_directories, parents = _bind_destinations(entries)
    try:
        _publish_bound_entries(destinations, durability_directories)
    finally:
        for parent in parents:
            _close_bound_parent(parent)


def _publish_bound_entries(
    destinations: tuple[_BoundDestination, ...],
    durability_directories: set[Path],
) -> None:
    _validate_supported_destinations(destinations)
    staged: dict[_BoundDestination, _StagedText] = {}
    sources: dict[_BoundDestination, _PrivateContainer] = {}
    expected_identities: dict[_BoundDestination, tuple[int, int]] = {}
    backups: dict[_BoundDestination, _PrivateContainer | None] = {}
    backup_containers: list[_PrivateContainer] = []
    source_containers: list[_PrivateContainer] = []
    quarantine_containers: list[_PrivateContainer] = []
    published_owned: dict[_BoundDestination, _PublicationOwnership] = {}
    parents = {destination.parent for destination in destinations}
    try:
        for destination in destinations:
            staged[destination] = _stage_text(
                destination.parent, destination.name, destination.text
            )
        for destination in destinations:
            expected_identities[destination] = staged[destination].identity
            source_container = _create_private_container(destination, ".source")
            source_containers.append(source_container)
            _replace_at(
                staged[destination].name,
                "original",
                src_dir_fd=destination.parent.descriptor,
                dst_dir_fd=source_container.descriptor,
            )
            sources[destination] = source_container
            try:
                source_stat = os.stat(
                    "original",
                    dir_fd=source_container.descriptor,
                    follow_symlinks=False,
                )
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
        _preflight_atomic_noreplace(parents)
        for destination in destinations:
            if _lexists(destination):
                container = _create_backup_container(destination)
                backup_containers.append(container)
                _replace_at(
                    destination.name,
                    "original",
                    src_dir_fd=destination.parent.descriptor,
                    dst_dir_fd=container.descriptor,
                )
                backups[destination] = container
                mode = os.stat(
                    "original",
                    dir_fd=container.descriptor,
                    follow_symlinks=False,
                ).st_mode
                if not (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
                    raise ValueError("Atomic text destination changed to an unsupported type.")
            else:
                backups[destination] = None
        for destination in destinations:
            source = sources[destination]
            if backups[destination] is None:
                _rename_noreplace(
                    source.descriptor,
                    "original",
                    destination.parent.descriptor,
                    destination.name,
                )
                published_owned[destination] = _PublicationOwnership(
                    expected_identities[destination], False
                )
                destination_stat = os.stat(
                    destination.name,
                    dir_fd=destination.parent.descriptor,
                    follow_symlinks=False,
                )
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
                _replace_at(
                    "original",
                    destination.name,
                    src_dir_fd=source.descriptor,
                    dst_dir_fd=destination.parent.descriptor,
                )
                published_owned[destination] = _PublicationOwnership(
                    expected_identities[destination], False
                )
                destination_stat = os.stat(
                    destination.name,
                    dir_fd=destination.parent.descriptor,
                    follow_symlinks=False,
                )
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
        recovery_containers: set[_PrivateContainer] = set()
        original_recovery_indexes: set[int] = set()
        external_recovery_indexes: set[int] = set()
        rollback_errors: list[Exception] = []
        for destination_index in range(len(destinations) - 1, -1, -1):
            destination = destinations[destination_index]
            if destination not in backups:
                continue
            if destination in published_owned:
                ownership = published_owned[destination]
                try:
                    quarantine = _create_private_container(destination, ".backup")
                    quarantine_containers.append(quarantine)
                    recovery_containers.add(quarantine)
                    external_recovery_indexes.add(destination_index)
                    try:
                        _replace_at(
                            destination.name,
                            "original",
                            src_dir_fd=destination.parent.descriptor,
                            dst_dir_fd=quarantine.descriptor,
                        )
                    except FileNotFoundError:
                        recovery_containers.discard(quarantine)
                        external_recovery_indexes.discard(destination_index)
                    except Exception:
                        recovery_containers.discard(quarantine)
                        external_recovery_indexes.discard(destination_index)
                        raise
                    else:
                        quarantined_stat = os.stat(
                            "original",
                            dir_fd=quarantine.descriptor,
                            follow_symlinks=False,
                        )
                        if (
                            stat.S_ISREG(quarantined_stat.st_mode)
                            and stat.S_IMODE(quarantined_stat.st_mode) == 0o600
                            and (
                                quarantined_stat.st_dev,
                                quarantined_stat.st_ino,
                            )
                            == ownership.identity
                        ):
                            os.unlink("original", dir_fd=quarantine.descriptor)
                            recovery_containers.discard(quarantine)
                            external_recovery_indexes.discard(destination_index)
                        elif not ownership.validated:
                            rollback_errors.append(
                                EvidencePublicationError("source_binding_failed")
                            )
                        else:
                            _rename_noreplace(
                                quarantine.descriptor,
                                "original",
                                destination.parent.descriptor,
                                destination.name,
                            )
                            recovery_containers.discard(quarantine)
                            external_recovery_indexes.discard(destination_index)
                except Exception as quarantine_error:
                    rollback_errors.append(quarantine_error)

            backup = backups[destination]
            if backup is not None:
                try:
                    _rename_noreplace(
                        backup.descriptor,
                        "original",
                        destination.parent.descriptor,
                        destination.name,
                    )
                    backups[destination] = None
                except Exception as restore_error:
                    rollback_errors.append(restore_error)
                    recovery_containers.add(backup)
                    original_recovery_indexes.add(destination_index)
        _cleanup_staged_quietly(destinations, staged)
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
            _fsync_bound_directories(parents, recovery_containers)
            _fsync_parents((), durability_directories)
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
    cleanup_error = _cleanup_staged(destinations, staged)
    container_error = _cleanup_backup_containers(
        (*backup_containers, *source_containers, *quarantine_containers)
    )
    first_cleanup_error = cleanup_error or container_error
    fsync_error: Exception | None = None
    try:
        _fsync_bound_directories(parents)
        _fsync_parents((), durability_directories)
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
) -> tuple[tuple[_BoundDestination, ...], set[Path], tuple[_BoundParent, ...]]:
    bound: list[_BoundDestination] = []
    parents_by_path: dict[Path, _BoundParent] = {}
    durability_directories: set[Path] = set()
    try:
        for destination, text in entries:
            created_directories = _ensure_parent(destination.parent)
            bound_parent = destination.parent.resolve(strict=True)
            parent = parents_by_path.get(bound_parent)
            if parent is None:
                flags = (
                    os.O_RDONLY
                    | getattr(os, "O_DIRECTORY", 0)
                    | getattr(os, "O_CLOEXEC", 0)
                    | getattr(os, "O_NOFOLLOW", 0)
                )
                descriptor = os.open(bound_parent, flags)
                parent_stat = os.fstat(descriptor)
                if not stat.S_ISDIR(parent_stat.st_mode):
                    os.close(descriptor)
                    raise OSError("Evidence destination parent is not a directory.")
                parent = _BoundParent(
                    bound_parent,
                    descriptor,
                    (parent_stat.st_dev, parent_stat.st_ino),
                )
                parents_by_path[bound_parent] = parent
            bound.append(_BoundDestination(parent, destination.name, text))
            for created_directory in created_directories:
                actual_directory = created_directory.resolve(strict=True)
                durability_directories.update(
                    _durability_directories((actual_directory,))
                )
    except Exception as binding_error:
        for parent in parents_by_path.values():
            _close_bound_parent(parent)
        raise EvidencePublicationError(
            "source_binding_failed", errors=(binding_error,)
        ) from None
    destinations = tuple(bound)
    if len({(destination.parent, destination.name) for destination in destinations}) != len(
        destinations
    ):
        for parent in parents_by_path.values():
            _close_bound_parent(parent)
        raise ValueError("Atomic text destinations must be distinct.")
    return destinations, durability_directories, tuple(parents_by_path.values())


def _validate_supported_destinations(
    destinations: tuple[_BoundDestination, ...],
) -> None:
    for destination in destinations:
        try:
            mode = os.stat(
                destination.name,
                dir_fd=destination.parent.descriptor,
                follow_symlinks=False,
            ).st_mode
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


def _stage_text(parent: _BoundParent, destination_name: str, text: str) -> _StagedText:
    temporary_name, file_descriptor = _create_private_file(
        parent.descriptor,
        f".{destination_name}.",
        ".tmp",
    )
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
        return _StagedText(temporary_name, staged_identity)
    except Exception:
        if file_descriptor >= 0:
            os.close(file_descriptor)
        _unlink_at_quietly(parent.descriptor, temporary_name)
        raise


def _create_private_file(
    directory_descriptor: int, prefix: str, suffix: str
) -> tuple[str, int]:
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    for _ in range(128):
        name = f"{prefix}{secrets.token_hex(8)}{suffix}"
        try:
            descriptor = _open_at(
                name,
                flags,
                0o600,
                dir_fd=directory_descriptor,
            )
        except FileExistsError:
            continue
        return name, descriptor
    raise EvidencePublicationError("source_binding_failed")


def _create_backup_container(
    destination: _BoundDestination,
) -> _PrivateContainer:
    return _create_private_container(destination, ".backup")


def _create_private_container(
    destination: _BoundDestination, suffix: str
) -> _PrivateContainer:
    for _ in range(128):
        name = f".{destination.name}.{secrets.token_hex(8)}{suffix}"
        try:
            os.mkdir(name, 0o700, dir_fd=destination.parent.descriptor)
        except FileExistsError:
            continue
        descriptor: int | None = None
        try:
            flags = (
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NOFOLLOW", 0)
            )
            descriptor = _open_at(
                name,
                flags,
                dir_fd=destination.parent.descriptor,
            )
            container_stat = os.fstat(descriptor)
            if (
                not stat.S_ISDIR(container_stat.st_mode)
                or stat.S_IMODE(container_stat.st_mode) != 0o700
            ):
                raise OSError("Evidence backup container is not private.")
            destination.parent.container_descriptors.add(descriptor)
            return _PrivateContainer(destination.parent, name, descriptor)
        except Exception:
            if descriptor is not None:
                _close_quietly(descriptor)
            try:
                os.rmdir(name, dir_fd=destination.parent.descriptor)
            except Exception:
                pass
            raise
    raise EvidencePublicationError("source_binding_failed")


def _open_at(
    name: str,
    flags: int,
    mode: int = 0o777,
    *,
    dir_fd: int,
) -> int:
    return os.open(name, flags, mode, dir_fd=dir_fd)


def _replace_at(
    source_name: str,
    destination_name: str,
    *,
    src_dir_fd: int,
    dst_dir_fd: int,
) -> None:
    os.replace(
        source_name,
        destination_name,
        src_dir_fd=src_dir_fd,
        dst_dir_fd=dst_dir_fd,
    )


def _rename_noreplace(
    source_directory_descriptor: int,
    source_name: str,
    destination_directory_descriptor: int,
    destination_name: str,
) -> None:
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
        source_directory_descriptor,
        os.fsencode(source_name),
        destination_directory_descriptor,
        os.fsencode(destination_name),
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


def _preflight_atomic_noreplace(parents: Iterable[_BoundParent]) -> None:
    for parent in parents:
        probe_names: list[str] = []
        open_descriptors: list[int] = []
        primary_error: Exception | None = None
        try:
            source_name, source_descriptor = _create_private_file(
                parent.descriptor,
                ".evidence-noreplace-",
                ".probe",
            )
            probe_names.append(source_name)
            open_descriptors.append(source_descriptor)
            os.close(source_descriptor)
            open_descriptors.remove(source_descriptor)

            destination_name, destination_descriptor = _create_private_file(
                parent.descriptor,
                ".evidence-noreplace-",
                ".probe",
            )
            probe_names.append(destination_name)
            open_descriptors.append(destination_descriptor)
            os.close(destination_descriptor)
            open_descriptors.remove(destination_descriptor)
            os.unlink(destination_name, dir_fd=parent.descriptor)
            _rename_noreplace(
                parent.descriptor,
                source_name,
                parent.descriptor,
                destination_name,
            )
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

        cleanup_error = _cleanup_names(parent.descriptor, probe_names)
        fsync_error: Exception | None = None
        try:
            os.fsync(parent.descriptor)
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


def _lexists(destination: _BoundDestination) -> bool:
    try:
        os.stat(
            destination.name,
            dir_fd=destination.parent.descriptor,
            follow_symlinks=False,
        )
    except FileNotFoundError:
        return False
    return True


def _close_quietly(descriptor: int) -> None:
    try:
        os.close(descriptor)
    except Exception:
        pass


def _close_bound_parent(parent: _BoundParent) -> None:
    for descriptor in tuple(parent.container_descriptors):
        _close_quietly(descriptor)
        parent.container_descriptors.discard(descriptor)
    _close_quietly(parent.descriptor)


def _unlink_at_quietly(directory_descriptor: int, name: str) -> None:
    try:
        os.unlink(name, dir_fd=directory_descriptor)
    except FileNotFoundError:
        pass
    except Exception:
        pass


def _cleanup_names(
    directory_descriptor: int, names: Iterable[str]
) -> Exception | None:
    first_error: Exception | None = None
    for name in names:
        try:
            os.unlink(name, dir_fd=directory_descriptor)
        except FileNotFoundError:
            pass
        except Exception as exc:
            if first_error is None:
                first_error = exc
    return first_error


def _cleanup_staged(
    destinations: Iterable[_BoundDestination],
    staged: dict[_BoundDestination, _StagedText],
) -> Exception | None:
    del destinations
    first_error: Exception | None = None
    for destination, stage in staged.items():
        cleanup_error = _cleanup_names(
            destination.parent.descriptor,
            (stage.name,),
        )
        if first_error is None and cleanup_error is not None:
            first_error = cleanup_error
    return first_error


def _cleanup_staged_quietly(
    destinations: Iterable[_BoundDestination],
    staged: dict[_BoundDestination, _StagedText],
) -> None:
    _cleanup_staged(destinations, staged)


def _cleanup_backup_containers(
    containers: Iterable[_PrivateContainer],
) -> Exception | None:
    first_error: Exception | None = None
    for container in containers:
        try:
            os.unlink("original", dir_fd=container.descriptor)
        except FileNotFoundError:
            pass
        except Exception as exc:
            if first_error is None:
                first_error = exc
        try:
            os.rmdir(container.name, dir_fd=container.parent.descriptor)
        except Exception as exc:
            if first_error is None:
                first_error = exc
    return first_error


def _cleanup_backup_containers_quietly(
    containers: Iterable[_PrivateContainer],
) -> None:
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


def _fsync_bound_directories(
    parents: Iterable[_BoundParent],
    containers: Iterable[_PrivateContainer] = (),
) -> None:
    descriptors = {parent.descriptor for parent in parents}
    descriptors.update(container.descriptor for container in containers)
    first_error: Exception | None = None
    for descriptor in descriptors:
        try:
            os.fsync(descriptor)
        except Exception as exc:
            if first_error is None:
                first_error = exc
    if first_error is not None:
        raise first_error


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
