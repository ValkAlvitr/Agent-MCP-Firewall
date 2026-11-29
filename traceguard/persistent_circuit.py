"""Stable, non-reversible identities for persistent circuit markers."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass


_IDENTITY_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://[^\s\x00-\x1f\x7f]+$")
_FINGERPRINT_PATTERN = re.compile(r"^[0-9a-f]{64}$")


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
