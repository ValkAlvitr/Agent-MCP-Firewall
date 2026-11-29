"""Stable, non-reversible identities for persistent circuit markers."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
import threading
from datetime import datetime, timedelta, timezone
from dataclasses import dataclass
from pathlib import Path


_IDENTITY_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://[^\s\x00-\x1f\x7f]+$")
_FINGERPRINT_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_SCHEMA_VERSION = 1
_MAX_MARKER_SIZE = 16 * 1024
_STORE_LOCK = threading.RLock()


class PersistentCircuitStorageError(RuntimeError):
    """A safe, non-sensitive failure while reading or writing circuit state."""


def _safe_error() -> PersistentCircuitStorageError:
    return PersistentCircuitStorageError("persistent circuit state is unavailable")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _validated_identity(value: str, name: str) -> str:
    if not isinstance(value, str) or not _IDENTITY_PATTERN.fullmatch(value):
        raise ValueError(f"{name} must be a non-empty canonical URI")
    return value


def _fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class CircuitIdentity:
    """Fingerprints binding a circuit marker to one audit database and backend."""

    database_fingerprint: str
    backend_fingerprint: str

    def __post_init__(self) -> None:
        if not isinstance(self.database_fingerprint, str) or not _FINGERPRINT_PATTERN.fullmatch(
            self.database_fingerprint
        ):
            raise ValueError("database_fingerprint must be a lowercase SHA-256 hex digest")
        if not isinstance(self.backend_fingerprint, str) or not _FINGERPRINT_PATTERN.fullmatch(
            self.backend_fingerprint
        ):
            raise ValueError("backend_fingerprint must be a lowercase SHA-256 hex digest")

    @classmethod
    def from_identities(
        cls, database_identity: str, backend_identity: str
    ) -> "CircuitIdentity":
        database = _validated_identity(database_identity, "database_identity")
        backend = _validated_identity(backend_identity, "backend_identity")
        return cls(_fingerprint(database), _fingerprint(backend))


def marker_key(database_identity: str, backend_identity: str) -> str:
    """Return a deterministic SHA-256 key scoped to both canonical identities."""

    identity = CircuitIdentity.from_identities(database_identity, backend_identity)
    canonical = json.dumps(
        ["traceguard-persistent-circuit-v1", identity.database_fingerprint,
         identity.backend_fingerprint],
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("ascii")
    return hashlib.sha256(canonical).hexdigest()


class PersistentCircuitStore:
    """Single-host persistence; implicit sidecars require a local path, not a URI."""

    _FIELDS = {
        "schema_version", "marker_key", "database_sha256", "backend_sha256",
        "failure_category", "trace_id", "created_at",
    }

    def __init__(self, audit_database_path, *, state_dir=None):
        configured = state_dir if state_dir is not None else os.environ.get("TRACEGUARD_CIRCUIT_DIR")
        db_path = os.fspath(audit_database_path) if audit_database_path is not None else ""
        if configured is None:
            if (not isinstance(db_path, str) or not db_path or db_path == ":memory:"
                    or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", db_path)):
                raise _safe_error()
            configured = Path(db_path).expanduser().resolve().parent / ".traceguard-circuits"
        self.directory = Path(configured).expanduser()
        try:
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._validate_directory()
        except Exception:
            raise _safe_error() from None

    def _validate_directory(self):
        st = os.lstat(self.directory)
        if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
            raise _safe_error()
        if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700:
            raise _safe_error()

    def _marker_path(self, identity):
        return self.directory / (identity.database_fingerprint + "-" + identity.backend_fingerprint + ".json")

    def _locked(self):
        class Lock:
            def __enter__(inner):
                _STORE_LOCK.acquire()
                try:
                    import fcntl
                    fd = os.open(self.directory / ".lock", os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
                    if os.fstat(fd).st_uid != os.getuid() or stat.S_IMODE(os.fstat(fd).st_mode) != 0o600:
                        os.close(fd)
                        raise _safe_error()
                    fcntl.flock(fd, fcntl.LOCK_EX)
                    inner.fd = fd
                except Exception:
                    _STORE_LOCK.release()
                    raise _safe_error() from None
                return inner
            def __exit__(inner, *exc):
                import fcntl
                fcntl.flock(inner.fd, fcntl.LOCK_UN)
                os.close(inner.fd)
                _STORE_LOCK.release()
        return Lock()

    def _write_all(self, fd, payload):
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError()
            view = view[written:]

    def _publish(self, temporary, destination):
        # Hard-link publication is atomic and fails if the marker already exists.
        os.link(temporary, destination, follow_symlinks=False)
        os.unlink(temporary)

    def _fsync_directory(self):
        fd = os.open(self.directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def mark_open(self, identity: CircuitIdentity, *, failure_category: str, trace_id: str):
        if (not isinstance(identity, CircuitIdentity)
                or not isinstance(failure_category, str) or not 1 <= len(failure_category) <= 128
                or any(ord(char) < 0x20 or ord(char) == 0x7f for char in failure_category)
                or not isinstance(trace_id, str) or not 1 <= len(trace_id) <= 1024
                or any(ord(char) < 0x20 or ord(char) == 0x7f for char in trace_id)):
            raise _safe_error()
        key = hashlib.sha256(json.dumps(["traceguard-persistent-circuit-v1", identity.database_fingerprint,
                                        identity.backend_fingerprint], separators=(",", ":")).encode()).hexdigest()
        data = {
            "schema_version": _SCHEMA_VERSION, "marker_key": key,
            "database_sha256": identity.database_fingerprint,
            "backend_sha256": identity.backend_fingerprint,
            "failure_category": failure_category, "trace_id": trace_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        payload = json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(payload) > _MAX_MARKER_SIZE:
            raise _safe_error()
        destination = self._marker_path(identity)
        temporary = self.directory / (".tmp-" + secrets.token_hex(16))
        fd = -1
        try:
            with self._locked():
                fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
                self._write_all(fd, payload)
                os.fsync(fd)
                os.close(fd); fd = -1
                self._publish(temporary, destination)
                try:
                    self._fsync_directory()
                except Exception:
                    # A failed durability barrier means success cannot be claimed.
                    try:
                        os.unlink(destination)
                    except OSError:
                        pass
                    raise
        except Exception:
            if fd >= 0:
                os.close(fd)
            try:
                temporary.unlink()
            except OSError:
                pass
            raise _safe_error() from None

    def _read_marker_locked(self, identity: CircuitIdentity):
        path = self._marker_path(identity)
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except FileNotFoundError:
            return None
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
                    or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > _MAX_MARKER_SIZE):
                raise _safe_error()
            raw = os.read(fd, _MAX_MARKER_SIZE + 1)
        finally:
            os.close(fd)
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
        expected_key = hashlib.sha256(json.dumps(["traceguard-persistent-circuit-v1", identity.database_fingerprint,
                                                   identity.backend_fingerprint], separators=(",", ":")).encode()).hexdigest()
        if (not isinstance(data, dict) or set(data) != self._FIELDS
                or type(data.get("schema_version")) is not int
                or data["schema_version"] != _SCHEMA_VERSION):
            raise _safe_error()
        if (data["marker_key"] != expected_key or data["database_sha256"] != identity.database_fingerprint
                or data["backend_sha256"] != identity.backend_fingerprint):
            raise _safe_error()
        if (not isinstance(data["failure_category"], str)
                or not 1 <= len(data["failure_category"]) <= 128
                or any(ord(char) < 0x20 or ord(char) == 0x7f for char in data["failure_category"])
                or not isinstance(data["trace_id"], str)
                or not 1 <= len(data["trace_id"]) <= 1024
                or any(ord(char) < 0x20 or ord(char) == 0x7f for char in data["trace_id"])
                or not isinstance(data["created_at"], str)):
            raise _safe_error()
        created = datetime.fromisoformat(data["created_at"])
        if created.utcoffset() != timedelta(0):
            raise _safe_error()
        return {key: data[key] for key in (
            "marker_key", "database_sha256", "backend_sha256", "failure_category", "trace_id", "created_at",
        )} | {"generation_sha256": hashlib.sha256(raw).hexdigest()}

    def inspect(self, identity: CircuitIdentity):
        """Return validated, non-secret marker metadata, or None when no marker exists."""
        if not isinstance(identity, CircuitIdentity):
            raise _safe_error()
        try:
            with self._locked():
                return self._read_marker_locked(identity)
        except Exception:
            raise _safe_error() from None

    def list_markers(self):
        """Return validated marker metadata only; malformed entries are omitted."""
        pattern = re.compile(r"^([0-9a-f]{64})-([0-9a-f]{64})\.json$")
        try:
            with self._locked():
                markers = []
                for entry in self.directory.iterdir():
                    match = pattern.fullmatch(entry.name)
                    if match is None:
                        continue
                    identity = CircuitIdentity(match.group(1), match.group(2))
                    try:
                        metadata = self._read_marker_locked(identity)
                    except Exception:
                        continue
                    if metadata is not None:
                        markers.append(metadata)
                return sorted(markers, key=lambda item: (item["database_sha256"], item["backend_sha256"]))
        except Exception:
            raise _safe_error() from None

    def is_open(self, identity: CircuitIdentity) -> bool:
        if not isinstance(identity, CircuitIdentity):
            raise _safe_error()
        return self.inspect(identity) is not None

    def clear(self, identity: CircuitIdentity, *, expected_marker_key: str, expected_generation_sha256: str):
        if (not isinstance(identity, CircuitIdentity) or not isinstance(expected_marker_key, str)
                or not isinstance(expected_generation_sha256, str)):
            raise _safe_error()
        try:
            with self._locked():
                metadata = self._read_marker_locked(identity)
                if metadata is None:
                    return None
                if not secrets.compare_digest(metadata["marker_key"], expected_marker_key):
                    raise _safe_error()
                if not secrets.compare_digest(metadata["generation_sha256"], expected_generation_sha256):
                    raise _safe_error()
                path = self._marker_path(identity)
                os.unlink(path)
                self._fsync_directory()
                return metadata
        except Exception:
            raise _safe_error() from None
