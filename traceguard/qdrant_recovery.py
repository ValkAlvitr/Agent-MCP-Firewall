"""Local Qdrant recovery connector with per-instance thread serialization.

The lock protects operations using one connector instance. It is not a cross-process
transaction or a substitute for backend-level concurrency control.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import struct
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from functools import wraps
from pathlib import Path
from threading import RLock
from types import MappingProxyType
from typing import Any, TypeVar
from uuid import UUID

from qdrant_client import QdrantClient, models

from traceguard.rag_connector import (
    HashEmbedding,
    JSONValue,
    RAGChunk,
    RetrievalHit,
    StoredPoint,
    canonical_sha256,
    payload_hash,
    stable_point_id,
    validate_chunks,
    validate_stored_point,
    vector_hash,
)
from traceguard.store import AuditStore


QDRANT_RECOVERY_CONFIG_SCHEMA = "qdrant_rag_recovery_config.v1"
_CONFIG_PROVENANCE_SCHEMA = "qdrant_rag_recovery_config_provenance.v1"
_CONFIG_FIELDS = frozenset(
    {
        "schema_version",
        "storage_mode",
        "active_collection",
        "quarantine_collection",
        "vector_size",
        "distance",
        "quarantine_policy",
        "review_actions",
    }
)
_REVIEW_ACTIONS = ["approve_restore", "confirm_delete"]
_COLLECTION_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,254}")
_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
_INGESTED_AT_LABEL = "deterministic_local_v1"
_PAYLOAD_FIELDS = frozenset(
    {
        "_text",
        "document_id",
        "chunk_id",
        "source_uri_hash",
        "content_hash",
        "metadata_hash",
        "ingested_at_label",
    }
)

RECOVERY_STATES = (
    "copy_pending",
    "copy_verified_delete_pending",
    "quarantined",
    "restored",
    "deleted",
    "failed_closed",
)
RECOVERY_OUTCOMES = (
    "completed",
    "already_completed",
    "not_ready",
    "delete_pending",
    "retry_pending",
    "failed_closed",
)
RECOVERY_ERROR_CODES = (
    "invalid_request",
    "active_lookup_failed",
    "point_not_found",
    "invalid_active_point",
    "quarantine_write_failed",
    "quarantine_write_ambiguous",
    "quarantine_ownership_conflict",
    "quarantine_verify_failed",
    "quarantine_cleanup_ambiguous",
    "active_delete_pending",
    "active_revalidation_ambiguous",
    "active_revalidation_missing",
    "active_binding_mismatch",
    "active_absence_ambiguous",
    "quarantine_copy_ambiguous",
    "migration_conflict",
    "migration_binding_mismatch",
    "record_integrity_failed",
    "migration_failed",
    "review_not_found",
    "review_not_ready",
    "disposition_conflict",
    "review_quarantine_missing",
    "review_quarantine_mismatch",
    "active_conflict",
    "active_restore_write_failed",
    "active_restore_ambiguous",
    "active_restore_verify_ambiguous",
    "active_restore_verify_failed",
    "active_cleanup_ambiguous",
    "review_delete_pending",
    "review_delete_ambiguous",
)
REVIEW_ACTIONS = ("approve_restore", "confirm_delete")
RECOVERY_REASONS = frozenset(
    {"rag_poisoning", "chunk_injection", "metadata_poisoning", "retrieval_hijack"}
)
_MIGRATION_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
_QUARANTINE_FIELDS = frozenset(
    {
        "original_collection",
        "original_point_id",
        "quarantine_reason",
        "quarantine_evidence_hash",
        "disposition",
        "migration_id",
    }
)


@dataclass(frozen=True)
class RecoveryResult:
    migration_id_hash: str
    point_id_hash: str
    state: str
    outcome: str
    error_code: str | None
    audit: tuple[Mapping[str, JSONValue], ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "migration_id_hash": self.migration_id_hash,
            "point_id_hash": self.point_id_hash,
            "state": self.state,
            "outcome": self.outcome,
            "error_code": self.error_code,
            "audit": [dict(entry) for entry in self.audit],
        }


@dataclass(frozen=True)
class _RecoveryRecord:
    migration_id: str
    point_id: str
    active_collection: str
    quarantine_collection: str
    original_vector_hash: str
    original_payload_hash: str
    expected_quarantine_vector_hash: str
    expected_quarantine_payload_hash: str
    reason: str
    evidence_hash: str
    state: str
    requested_action: str | None
    completed_action: str | None
    review_verified: bool
    seal: str

_ERROR_MESSAGES = {
    "closed": "Qdrant connector is closed",
    "collection_missing": "Qdrant collection is missing",
    "collection_schema_mismatch": "Qdrant collection schema does not match",
    "duplicate_identity": "Qdrant point identity already exists",
    "invalid_point": "Qdrant operation input or point is invalid",
    "backend_unavailable": "Qdrant backend is unavailable",
    "operation_failed": "Qdrant operation failed",
    "partial_write_ambiguous": "Qdrant batch write outcome is ambiguous",
    "close_failed": "Qdrant connector close failed",
}


class QdrantRecoveryError(RuntimeError):
    def __init__(self, code: str) -> None:
        if type(code) is not str or code not in _ERROR_MESSAGES:
            raise ValueError("Qdrant recovery error code is invalid")
        self.code = code
        super().__init__(_ERROR_MESSAGES[code])


def normalize_qdrant_recovery_config(payload: Any) -> dict[str, object]:
    if type(payload) is not dict:
        raise ValueError("config must be an exact object")
    if any(type(key) is not str for key in payload):
        raise ValueError("config fields must be exact strings")
    if set(payload.keys()) != _CONFIG_FIELDS:
        raise ValueError("config fields must match the schema exactly")

    _require_fixed(payload["schema_version"], QDRANT_RECOVERY_CONFIG_SCHEMA, "schema")
    _require_fixed(payload["storage_mode"], "local_persistent", "storage mode")
    active = _config_collection(payload["active_collection"])
    quarantine = _config_collection(payload["quarantine_collection"])
    if active == quarantine:
        raise ValueError("collection names must be distinct")
    vector_size = _config_vector_size(payload["vector_size"])
    _require_fixed(payload["distance"], "cosine", "distance")
    _require_fixed(
        payload["quarantine_policy"], "copy_verify_delete", "quarantine policy"
    )
    actions = payload["review_actions"]
    if type(actions) is not list or len(actions) != 2:
        raise ValueError("review actions must match the fixed taxonomy")
    if any(type(value) is not str for value in actions) or actions != _REVIEW_ACTIONS:
        raise ValueError("review actions must match the fixed taxonomy")

    return {
        "schema_version": QDRANT_RECOVERY_CONFIG_SCHEMA,
        "storage_mode": "local_persistent",
        "active_collection": active,
        "quarantine_collection": quarantine,
        "vector_size": vector_size,
        "distance": "cosine",
        "quarantine_policy": "copy_verify_delete",
        "review_actions": list(_REVIEW_ACTIONS),
    }


def load_qdrant_recovery_config(path: str | Path) -> dict[str, object]:
    if type(path) is not str and not isinstance(path, Path):
        raise ValueError("config could not be loaded")
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
        pass
    else:
        return normalize_qdrant_recovery_config(payload)
    raise ValueError("config could not be loaded") from None


def qdrant_recovery_config_provenance(payload: Any) -> dict[str, object]:
    config = normalize_qdrant_recovery_config(payload)
    active = config["active_collection"]
    quarantine = config["quarantine_collection"]
    assert type(active) is str and type(quarantine) is str
    return {
        "provenance_schema_version": _CONFIG_PROVENANCE_SCHEMA,
        "schema_version": QDRANT_RECOVERY_CONFIG_SCHEMA,
        "active_collection_hash": hashlib.sha256(active.encode("utf-8")).hexdigest(),
        "quarantine_collection_hash": hashlib.sha256(
            quarantine.encode("utf-8")
        ).hexdigest(),
        "vector_size": config["vector_size"],
        "distance": "cosine",
        "storage_mode": "local_persistent",
        "quarantine_policy": "copy_verify_delete",
        "review_actions": list(_REVIEW_ACTIONS),
    }


def _require_fixed(value: object, expected: str, field: str) -> None:
    if type(value) is not str or value != expected:
        raise ValueError(f"{field} is unsupported")


def _config_collection(value: object) -> str:
    if type(value) is not str or _COLLECTION_PATTERN.fullmatch(value) is None:
        raise ValueError("collection name is invalid")
    return value


def _config_vector_size(value: object) -> int:
    if type(value) is not int or value < 8 or value > 4096:
        raise ValueError("vector size is outside the supported range")
    return value


def _persist_vector(vector: Sequence[float]) -> tuple[float, ...]:
    """Match Qdrant cosine storage normalization before hashing or writing."""
    values = tuple(float(value) for value in vector)
    norm = math.sqrt(sum(value * value for value in values))
    if norm == 0.0:
        return tuple(struct.unpack("!f", struct.pack("!f", value))[0] for value in values)
    return tuple(
        struct.unpack("!f", struct.pack("!f", value / norm))[0] for value in values
    )


_T = TypeVar("_T")


def _serialized(operation: Callable[..., _T]) -> Callable[..., _T]:
    @wraps(operation)
    def locked(self: "QdrantLocalConnector", *args: Any, **kwargs: Any) -> _T:
        with self._lock:
            return operation(self, *args, **kwargs)

    return locked


class RecoveryExecutor:
    """In-process quarantine state machine serialized per executor instance.

    Instances should have a bounded lifetime. Terminal tombstones are retained only
    for that lifetime; durable retention belongs to a later persistence phase.
    """

    def __init__(
        self,
        connector: object,
        *,
        active_collection: str,
        quarantine_collection: str,
        audit_store: AuditStore | None = None,
    ) -> None:
        try:
            active = _config_collection(active_collection)
            quarantine = _config_collection(quarantine_collection)
        except ValueError:
            raise ValueError("recovery collections are invalid") from None
        if active == quarantine:
            raise ValueError("recovery collections must be distinct")
        self._connector = connector
        self._active_collection = active
        self._quarantine_collection = quarantine
        self._audit_store = audit_store
        self._records: dict[str, _RecoveryRecord] = {}
        self._lock = RLock()
        if self._audit_store is not None:
            self._load_persisted_records()

    def _load_persisted_records(self) -> None:
        assert self._audit_store is not None
        for row in self._audit_store.list_pending_qdrant_recovery_ledgers():
            try:
                record = _RecoveryRecord(
                    migration_id=str(row["migration_id"]),
                    point_id=str(row["point_id"]),
                    active_collection=str(row["active_collection"]),
                    quarantine_collection=str(row["quarantine_collection"]),
                    original_vector_hash=str(row["original_vector_hash"]),
                    original_payload_hash=str(row["original_payload_hash"]),
                    expected_quarantine_vector_hash=str(row["expected_quarantine_vector_hash"]),
                    expected_quarantine_payload_hash=str(row["expected_quarantine_payload_hash"]),
                    reason=str(row["reason"]),
                    evidence_hash=str(row["evidence_hash"]),
                    state=str(row["state"]),
                    requested_action=row["requested_action"],
                    completed_action=row["completed_action"],
                    review_verified=bool(row["review_verified"]),
                    seal="",
                )
                self._records[record.migration_id] = replace(record, seal=_record_seal(record))
            except (KeyError, TypeError, ValueError):
                continue

    def reconcile_pending_recoveries(self) -> tuple[RecoveryResult, ...]:
        with self._lock:
            results: list[RecoveryResult] = []
            for record in tuple(self._records.values()):
                if record.state not in ("copy_pending", "copy_verified_delete_pending"):
                    continue
                result = (
                    self._resume_copy(record)
                    if record.state == "copy_pending"
                    else self._resume_delete(record)
                )
                results.append(result)
                if self._audit_store is not None:
                    current = self._audit_store.get_qdrant_recovery_ledger(record.migration_id)
                    if current is not None:
                        self._audit_store.update_qdrant_recovery_ledger(
                            record.migration_id,
                            attempts=int(current["attempts"]) + 1,
                            last_error_code=result.error_code,
                        )
            return tuple(results)

    def quarantine(
        self,
        point_id: str,
        *,
        reason: str,
        evidence_hash: str,
        migration_id: str,
    ) -> RecoveryResult:
        with self._lock:
            if not self._valid_inputs(point_id, reason, evidence_hash, migration_id):
                return self._result(
                    migration_id,
                    point_id,
                    "failed_closed",
                    "failed_closed",
                    "invalid_request",
                    (),
                )

            record = self._records.get(migration_id)
            if record is not None:
                if not self._record_is_intact(record):
                    return self._result(
                        migration_id,
                        point_id,
                        "failed_closed",
                        "failed_closed",
                        "record_integrity_failed",
                        (),
                    )
                if not self._same_binding(
                    record, point_id, reason, evidence_hash, migration_id
                ):
                    return self._result(
                        migration_id,
                        point_id,
                        "failed_closed",
                        "failed_closed",
                        "migration_binding_mismatch",
                        (),
                    )
                if record.state in ("quarantined", "failed_closed"):
                    return self._result(
                        migration_id,
                        point_id,
                        record.state,
                        "already_completed",
                        None if record.state == "quarantined" else "migration_failed",
                        (),
                    )
                if record.state == "copy_verified_delete_pending":
                    return self._resume_delete(record)
                if record.state == "copy_pending":
                    return self._resume_copy(record)
                return self._result(
                    migration_id,
                    point_id,
                    "failed_closed",
                    "failed_closed",
                    "record_integrity_failed",
                    (),
                )

            for existing in self._records.values():
                if (
                    existing.point_id == point_id
                    and existing.state != "failed_closed"
                ):
                    return self._result(
                        migration_id,
                        point_id,
                        "failed_closed",
                        "failed_closed",
                        "migration_conflict",
                        (),
                    )
            return self._start_quarantine(point_id, reason, evidence_hash, migration_id)

    def review(
        self, point_id: str, *, migration_id: str, action: str
    ) -> RecoveryResult:
        with self._lock:
            if not self._valid_review_inputs(point_id, migration_id, action):
                return self._result(
                    migration_id,
                    point_id,
                    "failed_closed",
                    "failed_closed",
                    "invalid_request",
                    (),
                )
            record = self._records.get(migration_id)
            if record is None:
                binding_exists = any(
                    existing.point_id == point_id
                    for existing in self._records.values()
                    if type(existing) is _RecoveryRecord
                )
                return self._result(
                    migration_id,
                    point_id,
                    "failed_closed",
                    "failed_closed",
                    (
                        "migration_binding_mismatch"
                        if binding_exists
                        else "review_not_found"
                    ),
                    (),
                )
            if not self._record_is_intact(record):
                return self._result(
                    migration_id,
                    point_id,
                    "failed_closed",
                    "failed_closed",
                    "record_integrity_failed",
                    (),
                )
            if record.point_id != point_id or record.migration_id != migration_id:
                return self._result(
                    migration_id,
                    point_id,
                    "failed_closed",
                    "failed_closed",
                    "migration_binding_mismatch",
                    (),
                )
            if record.completed_action is not None:
                if record.completed_action == action:
                    return self._result(
                        migration_id,
                        point_id,
                        record.state,
                        "already_completed",
                        None,
                        (),
                    )
                return self._result(
                    migration_id,
                    point_id,
                    "failed_closed",
                    "failed_closed",
                    "disposition_conflict",
                    (),
                )
            if record.requested_action not in (None, action):
                return self._result(
                    migration_id,
                    point_id,
                    "failed_closed",
                    "failed_closed",
                    "disposition_conflict",
                    (),
                )
            if record.state != "quarantined":
                return self._result(
                    migration_id,
                    point_id,
                    record.state,
                    "not_ready",
                    "review_not_ready",
                    (),
                )
            return self._execute_review(record, action)

    def _execute_review(self, record: _RecoveryRecord, action: str) -> RecoveryResult:
        audit: list[Mapping[str, JSONValue]] = []
        copy_status, copied = self._review_copy_status(record)
        audit.append(
            _audit(
                "review_quarantine_verify",
                "succeeded" if copy_status == "exact" else "failed",
            )
        )
        if copy_status == "missing" and record.review_verified:
            if action == "confirm_delete" or self._active_status(record) == "exact":
                terminal_state = (
                    "deleted" if action == "confirm_delete" else "restored"
                )
                completed = self._set_record(
                    record,
                    state=terminal_state,
                    completed_action=action,
                )
                return self._result(
                    record.migration_id,
                    record.point_id,
                    completed.state,
                    "completed",
                    None,
                    audit,
                )
        if copy_status != "exact" or copied is None:
            error_code = {
                "missing": "review_quarantine_missing",
                "mismatch": "review_quarantine_mismatch",
                "ambiguous": "quarantine_copy_ambiguous",
            }[copy_status]
            return self._result(
                record.migration_id,
                record.point_id,
                record.state,
                "retry_pending" if copy_status == "ambiguous" else "failed_closed",
                error_code,
                audit,
            )
        if not record.review_verified:
            record = self._set_record(
                record, requested_action=action, review_verified=True
            )
        if action == "confirm_delete":
            return self._delete_review_copy(record, "deleted", audit)
        return self._restore_review_copy(record, copied, audit)

    def _review_copy_status(
        self, record: _RecoveryRecord
    ) -> tuple[str, StoredPoint | None]:
        try:
            point = self._connector.get_point(  # type: ignore[attr-defined]
                record.quarantine_collection, record.point_id
            )
            if point is None:
                return "missing", None
            exact = (
                point.point_id == record.point_id
                and vector_hash(point.vector)
                == record.expected_quarantine_vector_hash
                and payload_hash(point.payload)
                == record.expected_quarantine_payload_hash
            )
        except Exception:
            return "ambiguous", None
        return ("exact", point) if exact else ("mismatch", point)

    def _restore_review_copy(
        self,
        record: _RecoveryRecord,
        copied: StoredPoint,
        audit: list[Mapping[str, JSONValue]],
    ) -> RecoveryResult:
        try:
            payload = _thaw_json(copied.payload)
            for field in _QUARANTINE_FIELDS:
                payload.pop(field, None)
            original = StoredPoint(record.point_id, copied.vector, payload)
            valid = (
                vector_hash(original.vector) == record.original_vector_hash
                and payload_hash(original.payload) == record.original_payload_hash
            )
        except Exception:
            valid = False
            original = None
        if not valid or original is None:
            audit.append(_audit("active_restore", "failed"))
            return self._result(
                record.migration_id,
                record.point_id,
                record.state,
                "failed_closed",
                "review_quarantine_mismatch",
                audit,
            )

        active_status = self._active_status(record)
        restore_status = active_status
        if active_status == "missing":
            try:
                restore_status = self._connector.upsert_point_if_absent(  # type: ignore[attr-defined]
                    record.active_collection,
                    original,
                    expected_vector_hash=record.original_vector_hash,
                    expected_payload_hash=record.original_payload_hash,
                )
            except Exception:
                restore_status = self._active_status(record)
                if restore_status == "missing":
                    restore_status = "write_failed"
        audit.append(
            _audit(
                "active_restore",
                "succeeded"
                if restore_status in ("exact", "inserted", "already_exact")
                else "failed",
            )
        )
        if restore_status in ("mismatch", "conflict"):
            return self._result(
                record.migration_id,
                record.point_id,
                record.state,
                "failed_closed",
                "active_conflict",
                audit,
            )
        if restore_status in ("ambiguous",):
            return self._result(
                record.migration_id,
                record.point_id,
                record.state,
                "retry_pending",
                "active_restore_ambiguous",
                audit,
            )
        if restore_status in ("missing", "write_failed"):
            return self._result(
                record.migration_id,
                record.point_id,
                record.state,
                "retry_pending",
                "active_restore_write_failed",
                audit,
            )

        inserted_by_review = restore_status == "inserted"
        verification = self._active_status(record)
        audit.append(
            _audit(
                "active_restore_verify",
                "succeeded" if verification == "exact" else "failed",
            )
        )
        if verification != "exact":
            if not inserted_by_review:
                ambiguous = verification == "ambiguous"
                return self._result(
                    record.migration_id,
                    record.point_id,
                    record.state,
                    "retry_pending" if ambiguous else "failed_closed",
                    (
                        "active_restore_verify_ambiguous"
                        if ambiguous
                        else "active_conflict"
                        if verification == "mismatch"
                        else "active_restore_verify_failed"
                    ),
                    audit,
                )
            cleanup_certain = self._cleanup_restored_active(record, audit)
            return self._result(
                record.migration_id,
                record.point_id,
                record.state,
                "retry_pending" if verification == "ambiguous" else "failed_closed",
                (
                    "active_restore_verify_failed"
                    if cleanup_certain
                    else "active_cleanup_ambiguous"
                ),
                audit,
            )
        return self._delete_review_copy(record, "restored", audit)

    def _cleanup_restored_active(
        self, record: _RecoveryRecord, audit: list[Mapping[str, JSONValue]]
    ) -> bool:
        try:
            outcome = self._connector.delete_point_if_matches(  # type: ignore[attr-defined]
                record.active_collection,
                record.point_id,
                vector_hash_value=record.original_vector_hash,
                payload_hash_value=record.original_payload_hash,
            )
        except Exception:
            outcome = None
        certain = outcome in ("deleted", "missing", "mismatch")
        audit.append(
            _audit("active_restore_cleanup", "succeeded" if certain else "failed")
        )
        return certain

    def _delete_review_copy(
        self,
        record: _RecoveryRecord,
        terminal_state: str,
        audit: list[Mapping[str, JSONValue]],
    ) -> RecoveryResult:
        try:
            outcome = self._connector.delete_point_if_matches(  # type: ignore[attr-defined]
                record.quarantine_collection,
                record.point_id,
                vector_hash_value=record.expected_quarantine_vector_hash,
                payload_hash_value=record.expected_quarantine_payload_hash,
            )
        except Exception:
            outcome = None
        if outcome in ("deleted", "missing"):
            status = "succeeded"
        elif outcome == "mismatch":
            status = "failed"
        else:
            copy_status, _ = self._review_copy_status(record)
            if copy_status == "missing":
                outcome = "deleted"
                status = "succeeded"
            elif copy_status == "mismatch":
                outcome = "mismatch"
                status = "failed"
            elif copy_status == "ambiguous":
                outcome = "ambiguous"
                status = "failed"
            else:
                outcome = "pending"
                status = "failed"
        audit.append(_audit("review_quarantine_delete", status))
        if outcome in ("deleted", "missing"):
            completed = self._set_record(
                record,
                state=terminal_state,
                completed_action=record.requested_action,
            )
            return self._result(
                record.migration_id,
                record.point_id,
                completed.state,
                "completed",
                None,
                audit,
            )
        error_code = (
            "review_quarantine_mismatch"
            if outcome == "mismatch"
            else "review_delete_ambiguous"
            if outcome == "ambiguous"
            else "review_delete_pending"
        )
        return self._result(
            record.migration_id,
            record.point_id,
            record.state,
            "retry_pending" if outcome != "mismatch" else "failed_closed",
            error_code,
            audit,
        )

    def _start_quarantine(
        self, point_id: str, reason: str, evidence_hash: str, migration_id: str
    ) -> RecoveryResult:
        audit: list[Mapping[str, JSONValue]] = []
        lookup_failed = False
        original: StoredPoint | None = None
        try:
            original = self._connector.get_point(  # type: ignore[attr-defined]
                self._active_collection, point_id
            )
        except Exception:
            lookup_failed = True
        if lookup_failed:
            audit.append(_audit("active_lookup", "failed"))
            return self._result(
                migration_id,
                point_id,
                "failed_closed",
                "failed_closed",
                "active_lookup_failed",
                audit,
            )
        audit.append(_audit("active_lookup", "succeeded"))
        if original is None:
            return self._result(
                migration_id,
                point_id,
                "failed_closed",
                "failed_closed",
                "point_not_found",
                audit,
            )
        try:
            if original.point_id != point_id or _QUARANTINE_FIELDS.intersection(
                original.payload
            ):
                raise ValueError
            extended_payload = _thaw_json(original.payload)
            extended_payload.update(
                {
                    "original_collection": self._active_collection,
                    "original_point_id": point_id,
                    "quarantine_reason": reason,
                    "quarantine_evidence_hash": evidence_hash,
                    "disposition": "pending_review",
                    "migration_id": migration_id,
                }
            )
            copied = StoredPoint(point_id, original.vector, extended_payload)
            record = self._new_record(
                original, copied, reason, evidence_hash, migration_id
            )
        except Exception:
            return self._result(
                migration_id,
                point_id,
                "failed_closed",
                "failed_closed",
                "invalid_active_point",
                audit,
            )
        self._records[migration_id] = record
        self._persist_record(record)
        return self._write_copy(record, copied, audit)

    def _write_copy(
        self,
        record: _RecoveryRecord,
        copied: StoredPoint,
        audit: list[Mapping[str, JSONValue]],
    ) -> RecoveryResult:
        write_failed = False
        try:
            self._connector.upsert_point(  # type: ignore[attr-defined]
                self._quarantine_collection, copied
            )
        except Exception:
            write_failed = True
        audit.append(
            _audit("quarantine_upsert", "failed" if write_failed else "succeeded")
        )
        copy_status = self._copy_status(record)
        audit.append(
            _audit(
                "quarantine_verify",
                "succeeded" if copy_status == "exact" else "failed",
            )
        )
        if copy_status == "exact":
            pending = self._set_state(record, "copy_verified_delete_pending")
            return self._delete_active(pending, audit)

        if write_failed and copy_status == "ambiguous":
            return self._result(
                record.migration_id,
                record.point_id,
                "copy_pending",
                "retry_pending",
                "quarantine_write_ambiguous",
                audit,
            )
        if write_failed and copy_status == "mismatch":
            self._set_state(record, "failed_closed")
            return self._result(
                record.migration_id,
                record.point_id,
                "failed_closed",
                "failed_closed",
                "quarantine_ownership_conflict",
                audit,
            )
        if write_failed and copy_status == "missing":
            self._set_state(record, "failed_closed")
            return self._result(
                record.migration_id,
                record.point_id,
                "failed_closed",
                "failed_closed",
                "quarantine_write_failed",
                audit,
            )

        cleanup_certain = self._cleanup_bad_copy(record, audit)
        self._set_state(record, "failed_closed")
        return self._result(
            record.migration_id,
            record.point_id,
            "failed_closed",
            "failed_closed",
            (
                "quarantine_verify_failed"
                if cleanup_certain
                else "quarantine_cleanup_ambiguous"
            ),
            audit,
        )

    def _resume_copy(self, record: _RecoveryRecord) -> RecoveryResult:
        audit: list[Mapping[str, JSONValue]] = []
        copy_status = self._copy_status(record)
        if copy_status == "exact":
            audit.append(_audit("quarantine_verify", "succeeded"))
            pending = self._set_state(record, "copy_verified_delete_pending")
            return self._delete_active(pending, audit)
        if copy_status == "ambiguous":
            audit.append(_audit("quarantine_verify", "failed"))
            return self._result(
                record.migration_id,
                record.point_id,
                "copy_pending",
                "retry_pending",
                "quarantine_write_ambiguous",
                audit,
            )
        if copy_status == "mismatch":
            audit.append(_audit("quarantine_verify", "failed"))
            self._set_state(record, "failed_closed")
            return self._result(
                record.migration_id,
                record.point_id,
                "failed_closed",
                "failed_closed",
                "quarantine_ownership_conflict",
                audit,
            )

        active_failed = False
        original: StoredPoint | None = None
        try:
            original = self._connector.get_point(  # type: ignore[attr-defined]
                self._active_collection, record.point_id
            )
            valid = (
                original is not None
                and original.point_id == record.point_id
                and vector_hash(original.vector) == record.original_vector_hash
                and payload_hash(original.payload) == record.original_payload_hash
            )
        except Exception:
            active_failed = True
            valid = False
        if active_failed or not valid or original is None:
            return self._result(
                record.migration_id,
                record.point_id,
                "copy_pending",
                "retry_pending",
                "active_revalidation_ambiguous",
                audit,
            )
        payload = _thaw_json(original.payload)
        payload.update(
            {
                "original_collection": record.active_collection,
                "original_point_id": record.point_id,
                "quarantine_reason": record.reason,
                "quarantine_evidence_hash": record.evidence_hash,
                "disposition": "pending_review",
                "migration_id": record.migration_id,
            }
        )
        copied = StoredPoint(record.point_id, original.vector, payload)
        return self._write_copy(record, copied, audit)

    def _resume_delete(self, record: _RecoveryRecord) -> RecoveryResult:
        audit: list[Mapping[str, JSONValue]] = []
        copy_status = self._copy_status(record)
        if copy_status == "ambiguous":
            audit.append(_audit("quarantine_verify", "failed"))
            return self._result(
                record.migration_id,
                record.point_id,
                record.state,
                "retry_pending",
                "quarantine_copy_ambiguous",
                audit,
            )
        if copy_status != "exact":
            audit.append(_audit("quarantine_verify", "failed"))
            self._set_state(record, "failed_closed")
            return self._result(
                record.migration_id,
                record.point_id,
                "failed_closed",
                "failed_closed",
                "quarantine_copy_ambiguous",
                audit,
            )
        audit.append(_audit("quarantine_verify", "succeeded"))
        return self._delete_active(record, audit)

    def _delete_active(
        self, record: _RecoveryRecord, audit: list[Mapping[str, JSONValue]]
    ) -> RecoveryResult:
        delete_failed = False
        outcome: str | None = None
        connector = self._connector
        try:
            outcome = connector.delete_point_if_matches(  # type: ignore[attr-defined]
                self._active_collection,
                record.point_id,
                vector_hash_value=record.original_vector_hash,
                payload_hash_value=record.original_payload_hash,
            )
        except Exception:
            delete_failed = True
        audit.append(
            _audit("active_delete", "failed" if delete_failed else "succeeded")
        )
        if not delete_failed and outcome in ("deleted", "missing"):
            completed = self._set_state(record, "quarantined")
            return self._result(
                record.migration_id,
                record.point_id,
                completed.state,
                "completed",
                None,
                audit,
            )
        if not delete_failed and outcome == "mismatch":
            return self._result(
                record.migration_id,
                record.point_id,
                "failed_closed",
                "failed_closed",
                "active_binding_mismatch",
                audit,
            )
        if not delete_failed:
            pending = self._set_state(record, "copy_verified_delete_pending")
            return self._result(
                record.migration_id,
                record.point_id,
                pending.state,
                "delete_pending",
                "active_delete_pending",
                audit,
            )

        absence_status = self._active_status(record)
        if absence_status == "missing":
            completed = self._set_state(record, "quarantined")
            return self._result(
                record.migration_id,
                record.point_id,
                completed.state,
                "completed",
                None,
                audit,
            )
        if absence_status == "mismatch":
            return self._result(
                record.migration_id,
                record.point_id,
                "failed_closed",
                "failed_closed",
                "active_binding_mismatch",
                audit,
            )
        pending = self._set_state(record, "copy_verified_delete_pending")
        return self._result(
            record.migration_id,
            record.point_id,
            pending.state,
            "delete_pending",
            (
                "active_absence_ambiguous"
                if absence_status == "ambiguous"
                else "active_delete_pending"
            ),
            audit,
        )

    def _active_status(self, record: _RecoveryRecord) -> str:
        failed = False
        point: StoredPoint | None = None
        try:
            point = self._connector.get_point(  # type: ignore[attr-defined]
                self._active_collection, record.point_id
            )
            matches = (
                point is not None
                and point.point_id == record.point_id
                and vector_hash(point.vector) == record.original_vector_hash
                and payload_hash(point.payload) == record.original_payload_hash
            )
        except Exception:
            failed = True
            matches = False
        if failed:
            return "ambiguous"
        if point is None:
            return "missing"
        return "exact" if matches else "mismatch"

    def _copy_status(self, record: _RecoveryRecord) -> str:
        failed = False
        point: StoredPoint | None = None
        try:
            point = self._connector.get_point(  # type: ignore[attr-defined]
                self._quarantine_collection, record.point_id
            )
            valid = (
                point is not None
                and point.point_id == record.point_id
                and vector_hash(point.vector)
                == record.expected_quarantine_vector_hash
                and payload_hash(point.payload)
                == record.expected_quarantine_payload_hash
            )
        except Exception:
            failed = True
            valid = False
        if failed:
            return "ambiguous"
        if point is None:
            return "missing"
        return "exact" if valid else "mismatch"

    def _cleanup_bad_copy(
        self, record: _RecoveryRecord, audit: list[Mapping[str, JSONValue]]
    ) -> bool:
        delete_failed = False
        outcome: str | None = None
        connector = self._connector
        try:
            outcome = connector.delete_point_if_matches(  # type: ignore[attr-defined]
                self._quarantine_collection,
                record.point_id,
                vector_hash_value=record.expected_quarantine_vector_hash,
                payload_hash_value=record.expected_quarantine_payload_hash,
            )
        except Exception:
            delete_failed = True
        audit.append(
            _audit(
                "quarantine_cleanup", "failed" if delete_failed else "succeeded"
            )
        )
        if not delete_failed:
            certain = outcome in ("deleted", "missing")
            audit.append(
                _audit(
                    "quarantine_cleanup_verify",
                    "succeeded" if certain else "failed",
                )
            )
            return certain

        lookup_failed = False
        remaining: StoredPoint | None = None
        try:
            remaining = self._connector.get_point(  # type: ignore[attr-defined]
                self._quarantine_collection, record.point_id
            )
        except Exception:
            lookup_failed = True
        certain = not lookup_failed and remaining is None
        audit.append(
            _audit(
                "quarantine_cleanup_verify", "succeeded" if certain else "failed"
            )
        )
        return certain

    def _new_record(
        self,
        original: StoredPoint,
        copied: StoredPoint,
        reason: str,
        evidence_hash: str,
        migration_id: str,
    ) -> _RecoveryRecord:
        record = _RecoveryRecord(
            migration_id=migration_id,
            point_id=original.point_id,
            active_collection=self._active_collection,
            quarantine_collection=self._quarantine_collection,
            original_vector_hash=vector_hash(original.vector),
            original_payload_hash=payload_hash(original.payload),
            expected_quarantine_vector_hash=vector_hash(copied.vector),
            expected_quarantine_payload_hash=payload_hash(copied.payload),
            reason=reason,
            evidence_hash=evidence_hash,
            state="copy_pending",
            requested_action=None,
            completed_action=None,
            review_verified=False,
            seal="",
        )
        return replace(record, seal=_record_seal(record))

    def _record_is_intact(self, record: _RecoveryRecord) -> bool:
        if type(record) is not _RecoveryRecord or record.state not in RECOVERY_STATES:
            return False
        if record.requested_action not in (None, *REVIEW_ACTIONS):
            return False
        if record.completed_action not in (None, *REVIEW_ACTIONS):
            return False
        if type(record.review_verified) is not bool:
            return False
        if record.completed_action is not None and (
            record.requested_action != record.completed_action
            or record.state not in ("restored", "deleted")
        ):
            return False
        if record.state in ("restored", "deleted") and record.completed_action is None:
            return False
        try:
            matches = record.seal == _record_seal(record)
        except Exception:
            return False
        return (
            matches
            and record.active_collection == self._active_collection
            and record.quarantine_collection == self._quarantine_collection
        )

    def _same_binding(
        self,
        record: _RecoveryRecord,
        point_id: str,
        reason: str,
        evidence_hash: str,
        migration_id: str,
    ) -> bool:
        return (
            record.migration_id == migration_id
            and record.point_id == point_id
            and record.reason == reason
            and record.evidence_hash == evidence_hash
        )

    def _set_state(self, record: _RecoveryRecord, state: str) -> _RecoveryRecord:
        return self._set_record(record, state=state)

    def _set_record(self, record: _RecoveryRecord, **changes: object) -> _RecoveryRecord:
        updated = replace(record, **changes, seal="")
        updated = replace(updated, seal=_record_seal(updated))
        self._records[record.migration_id] = updated
        self._persist_record(updated)
        return updated

    def _persist_record(self, record: _RecoveryRecord) -> None:
        if self._audit_store is None:
            return
        values = {
            "migration_id": record.migration_id,
            "point_id": record.point_id,
            "point_id_hash": hashlib.sha256(record.point_id.encode("utf-8")).hexdigest(),
            "active_collection": record.active_collection,
            "quarantine_collection": record.quarantine_collection,
            "original_vector_hash": record.original_vector_hash,
            "original_payload_hash": record.original_payload_hash,
            "expected_quarantine_vector_hash": record.expected_quarantine_vector_hash,
            "expected_quarantine_payload_hash": record.expected_quarantine_payload_hash,
            "reason": record.reason,
            "evidence_hash": record.evidence_hash,
            "state": record.state,
            "requested_action": record.requested_action,
            "completed_action": record.completed_action,
            "review_verified": record.review_verified,
            "attempts": 0,
            "last_error_code": None,
        }
        existing = self._audit_store.get_qdrant_recovery_ledger(record.migration_id)
        if existing is None:
            self._audit_store.create_qdrant_recovery_ledger(values)
        else:
            self._audit_store.update_qdrant_recovery_ledger(
                record.migration_id,
                state=record.state,
                requested_action=record.requested_action,
                completed_action=record.completed_action,
                review_verified=record.review_verified,
            )

    def _valid_review_inputs(
        self, point_id: object, migration_id: object, action: object
    ) -> bool:
        if (
            type(point_id) is not str
            or type(migration_id) is not str
            or type(action) is not str
        ):
            return False
        try:
            canonical_point = str(UUID(point_id)) == point_id
        except (ValueError, AttributeError):
            return False
        return (
            canonical_point
            and _MIGRATION_PATTERN.fullmatch(migration_id) is not None
            and action in REVIEW_ACTIONS
        )

    def _valid_inputs(
        self,
        point_id: object,
        reason: object,
        evidence_hash: object,
        migration_id: object,
    ) -> bool:
        if (
            type(point_id) is not str
            or type(reason) is not str
            or type(evidence_hash) is not str
            or type(migration_id) is not str
        ):
            return False
        try:
            canonical_point = str(UUID(point_id)) == point_id
        except (ValueError, AttributeError):
            return False
        return (
            canonical_point
            and reason in RECOVERY_REASONS
            and _SHA256_PATTERN.fullmatch(evidence_hash) is not None
            and _MIGRATION_PATTERN.fullmatch(migration_id) is not None
        )

    def _result(
        self,
        migration_id: object,
        point_id: object,
        state: str,
        outcome: str,
        error_code: str | None,
        audit: Sequence[Mapping[str, JSONValue]],
    ) -> RecoveryResult:
        return RecoveryResult(
            _safe_identifier_hash(migration_id),
            _safe_identifier_hash(point_id),
            state,
            outcome,
            error_code,
            tuple(audit),
        )


def _safe_identifier_hash(value: object) -> str:
    encoded = value.encode("utf-8") if type(value) is str else b"invalid"
    return hashlib.sha256(encoded).hexdigest()


def _audit(stage: str, status: str) -> Mapping[str, JSONValue]:
    return MappingProxyType({"stage": stage, "status": status})


def _record_seal(record: _RecoveryRecord) -> str:
    return canonical_sha256(
        {
            "migration_id": record.migration_id,
            "point_id": record.point_id,
            "active_collection": record.active_collection,
            "quarantine_collection": record.quarantine_collection,
            "original_vector_hash": record.original_vector_hash,
            "original_payload_hash": record.original_payload_hash,
            "expected_quarantine_vector_hash": record.expected_quarantine_vector_hash,
            "expected_quarantine_payload_hash": record.expected_quarantine_payload_hash,
            "reason": record.reason,
            "evidence_hash": record.evidence_hash,
            "state": record.state,
            "requested_action": record.requested_action,
            "completed_action": record.completed_action,
            "review_verified": record.review_verified,
        }
    )


class QdrantLocalConnector:
    def __init__(
        self,
        storage_path: str | Path,
        *,
        vector_size: int,
        distance: str,
        embedding: object | None = None,
    ) -> None:
        if type(storage_path) is str:
            if (
                not storage_path.strip()
                or "\0" in storage_path
                or storage_path == ":memory:"
            ):
                raise QdrantRecoveryError("backend_unavailable")
            bound_path = storage_path
        elif isinstance(storage_path, Path):
            bound_path = storage_path
        else:
            raise QdrantRecoveryError("backend_unavailable")
        try:
            size = _config_vector_size(vector_size)
            _require_fixed(distance, "cosine", "distance")
        except ValueError:
            raise QdrantRecoveryError("invalid_point") from None

        if embedding is None:
            embedder: object = HashEmbedding(size)
        else:
            embedder = embedding
        embed_function: object | None = None
        embedding_failed = False
        try:
            embed_function = getattr(embedder, "embed")
        except Exception:
            embedding_failed = True
        if embedding_failed or not callable(embed_function):
            raise QdrantRecoveryError("invalid_point") from None

        client: QdrantClient | None = None
        try:
            client = QdrantClient(path=bound_path)
        except Exception:
            pass
        if client is None:
            raise QdrantRecoveryError("backend_unavailable") from None
        self._client = client
        self._vector_size = size
        self._distance = distance
        self._embed_function = embed_function
        self._lock = RLock()
        self._state = "open"

    @_serialized
    def close(self) -> None:
        if self._state == "closed":
            return
        close_failed = False
        try:
            self._client.close()
        except Exception:
            close_failed = True
        if close_failed:
            self._state = "close_failed"
            raise QdrantRecoveryError("operation_failed") from None
        self._state = "closed"

    @_serialized
    def ensure_collection(
        self, collection: str, *, vector_size: int, distance: str
    ) -> None:
        self._require_open()
        name = self._collection(collection)
        try:
            requested_size = _config_vector_size(vector_size)
        except ValueError:
            raise QdrantRecoveryError("collection_schema_mismatch") from None
        if type(distance) is not str or distance != "cosine":
            raise QdrantRecoveryError("collection_schema_mismatch")
        if requested_size != self._vector_size or distance != self._distance:
            raise QdrantRecoveryError("collection_schema_mismatch")

        exists = self._backend_call(
            "operation_failed", lambda: self._client.collection_exists(name)
        )
        if not exists:
            self._backend_call(
                "operation_failed",
                lambda: self._client.create_collection(
                    collection_name=name,
                    vectors_config=models.VectorParams(
                        size=requested_size, distance=models.Distance.COSINE
                    ),
                ),
            )
            return

        info = self._backend_call(
            "operation_failed", lambda: self._client.get_collection(name)
        )
        try:
            vectors = info.config.params.vectors
            matches = (
                isinstance(vectors, models.VectorParams)
                and type(vectors.size) is int
                and vectors.size == requested_size
                and vectors.distance == models.Distance.COSINE
            )
        except (AttributeError, TypeError):
            matches = False
        if not matches:
            raise QdrantRecoveryError("collection_schema_mismatch")

    @_serialized
    def ingest(self, collection: str, chunks: Sequence[RAGChunk]) -> tuple[str, ...]:
        self._require_open()
        name = self._collection(collection)
        try:
            validated = validate_chunks(chunks)
        except (TypeError, ValueError) as error:
            code = (
                "duplicate_identity"
                if str(error) == "duplicate chunk identity"
                else "invalid_point"
            )
            raise QdrantRecoveryError(code) from None
        self._require_collection(name)
        if not validated:
            return ()

        points: list[models.PointStruct] = []
        point_ids: list[str] = []
        for value in validated:
            point_id = stable_point_id(name, value.document_id, value.chunk_id)
            vector = _persist_vector(self._embed(value.text))
            payload = {
                "_text": value.text,
                "document_id": value.document_id,
                "chunk_id": value.chunk_id,
                "source_uri_hash": canonical_sha256(value.source_uri),
                "content_hash": canonical_sha256(value.text),
                "metadata_hash": payload_hash(value.metadata),
                "ingested_at_label": _INGESTED_AT_LABEL,
            }
            point_ids.append(point_id)
            points.append(
                models.PointStruct(id=point_id, vector=list(vector), payload=payload)
            )

        existing = self._backend_call(
            "operation_failed",
            lambda: self._client.retrieve(
                collection_name=name,
                ids=point_ids,
                with_payload=False,
                with_vectors=False,
            ),
        )
        if existing:
            raise QdrantRecoveryError("duplicate_identity")
        upsert_failed = False
        try:
            self._client.upsert(collection_name=name, points=points, wait=True)
        except Exception:
            upsert_failed = True
        if upsert_failed:
            if self._compensate_batch(name, point_ids):
                raise QdrantRecoveryError("operation_failed") from None
            raise QdrantRecoveryError("partial_write_ambiguous") from None
        return tuple(point_ids)

    @_serialized
    def retrieve(
        self, collection: str, query: str, *, limit: int
    ) -> tuple[RetrievalHit, ...]:
        self._require_open()
        name = self._collection(collection)
        if type(query) is not str or not query.strip() or "\0" in query:
            raise QdrantRecoveryError("invalid_point")
        if type(limit) is not int or limit <= 0:
            raise QdrantRecoveryError("invalid_point")
        self._require_collection(name)
        vector = self._embed(query)
        response = self._backend_call(
            "operation_failed",
            lambda: self._client.query_points(
                collection_name=name,
                query=list(vector),
                limit=limit,
                with_payload=True,
                with_vectors=False,
            ),
        )
        try:
            raw_points = response.points
        except AttributeError:
            raise QdrantRecoveryError("invalid_point") from None
        hits = [self._retrieval_hit(point) for point in raw_points]
        hits.sort(key=lambda hit: (-hit.score, hit.point_id))
        return tuple(hits[:limit])

    @_serialized
    def get_point(self, collection: str, point_id: str) -> StoredPoint | None:
        self._require_open()
        name = self._collection(collection)
        identifier = self._point_id(point_id)
        self._require_collection(name)
        records = self._backend_call(
            "operation_failed",
            lambda: self._client.retrieve(
                collection_name=name,
                ids=[identifier],
                with_payload=True,
                with_vectors=True,
            ),
        )
        if not records:
            return None
        if len(records) != 1:
            raise QdrantRecoveryError("invalid_point")
        return self._stored_point(records[0])

    @_serialized
    def upsert_point(self, collection: str, point: StoredPoint) -> None:
        self._require_open()
        name = self._collection(collection)
        try:
            validate_stored_point(point, vector_size=self._vector_size)
            identifier = self._point_id(point.point_id)
            payload = _thaw_json(point.payload)
        except (TypeError, ValueError, QdrantRecoveryError):
            raise QdrantRecoveryError("invalid_point") from None
        self._require_collection(name)
        qdrant_point = models.PointStruct(
            id=identifier, vector=list(_persist_vector(point.vector)), payload=payload
        )
        self._backend_call(
            "operation_failed",
            lambda: self._client.upsert(
                collection_name=name, points=[qdrant_point], wait=True
            ),
        )

    @_serialized
    def upsert_point_if_absent(
        self,
        collection: str,
        point: StoredPoint,
        *,
        expected_vector_hash: str,
        expected_payload_hash: str,
    ) -> str:
        self._require_open()
        name = self._collection(collection)
        if (
            type(expected_vector_hash) is not str
            or _SHA256_PATTERN.fullmatch(expected_vector_hash) is None
            or type(expected_payload_hash) is not str
            or _SHA256_PATTERN.fullmatch(expected_payload_hash) is None
        ):
            raise QdrantRecoveryError("invalid_point")
        try:
            validate_stored_point(point, vector_size=self._vector_size)
            valid_expected = (
                vector_hash(point.vector) == expected_vector_hash
                and payload_hash(point.payload) == expected_payload_hash
            )
        except (TypeError, ValueError):
            raise QdrantRecoveryError("invalid_point") from None
        if not valid_expected:
            raise QdrantRecoveryError("invalid_point")
        self._point_id(point.point_id)
        self._require_collection(name)

        try:
            existing = self.get_point(name, point.point_id)
        except Exception:
            return "ambiguous"
        if existing is not None:
            if (
                vector_hash(existing.vector) == expected_vector_hash
                and payload_hash(existing.payload) == expected_payload_hash
            ):
                return "already_exact"
            return "conflict"

        write_failed = False
        try:
            self.upsert_point(name, point)
        except Exception:
            write_failed = True
        try:
            stored = self.get_point(name, point.point_id)
        except Exception:
            return "ambiguous"
        if stored is None:
            return "write_failed"
        if (
            vector_hash(stored.vector) == expected_vector_hash
            and payload_hash(stored.payload) == expected_payload_hash
        ):
            return "already_exact" if write_failed else "inserted"
        return "conflict"

    @_serialized
    def delete_point(self, collection: str, point_id: str) -> None:
        self._require_open()
        name = self._collection(collection)
        identifier = self._point_id(point_id)
        self._require_collection(name)
        self._backend_call(
            "operation_failed",
            lambda: self._client.delete(
                collection_name=name,
                points_selector=models.PointIdsList(points=[identifier]),
                wait=True,
            ),
        )

    @_serialized
    def delete_point_if_matches(
        self,
        collection: str,
        point_id: str,
        *,
        vector_hash_value: str,
        payload_hash_value: str,
    ) -> str:
        if (
            type(vector_hash_value) is not str
            or _SHA256_PATTERN.fullmatch(vector_hash_value) is None
            or type(payload_hash_value) is not str
            or _SHA256_PATTERN.fullmatch(payload_hash_value) is None
        ):
            raise QdrantRecoveryError("invalid_point")
        point = self.get_point(collection, point_id)
        if point is None:
            return "missing"
        if (
            vector_hash(point.vector) != vector_hash_value
            or payload_hash(point.payload) != payload_hash_value
        ):
            return "mismatch"

        delete_failed = False
        try:
            self.delete_point(collection, point_id)
        except Exception:
            delete_failed = True
        lookup_failed = False
        remaining: StoredPoint | None = None
        try:
            remaining = self.get_point(collection, point_id)
        except Exception:
            lookup_failed = True
        if lookup_failed:
            raise QdrantRecoveryError("operation_failed") from None
        if remaining is None:
            return "deleted"
        if (
            vector_hash(remaining.vector) != vector_hash_value
            or payload_hash(remaining.payload) != payload_hash_value
        ):
            return "mismatch"
        if delete_failed:
            raise QdrantRecoveryError("operation_failed") from None
        return "not_deleted"

    @_serialized
    def count(self, collection: str) -> int:
        self._require_open()
        name = self._collection(collection)
        self._require_collection(name)
        return self._count_existing(name)

    def _require_open(self) -> None:
        if self._state == "closed":
            raise QdrantRecoveryError("closed")
        if self._state == "close_failed":
            raise QdrantRecoveryError("close_failed")

    def _collection(self, value: object) -> str:
        try:
            return _config_collection(value)
        except ValueError:
            raise QdrantRecoveryError("invalid_point") from None

    def _point_id(self, value: object) -> str:
        if type(value) is not str:
            raise QdrantRecoveryError("invalid_point")
        try:
            parsed = UUID(value)
        except (ValueError, AttributeError):
            raise QdrantRecoveryError("invalid_point") from None
        if str(parsed) != value:
            raise QdrantRecoveryError("invalid_point")
        return value

    def _require_collection(self, name: str) -> None:
        exists = self._backend_call(
            "operation_failed", lambda: self._client.collection_exists(name)
        )
        if not exists:
            raise QdrantRecoveryError("collection_missing")

    def _count_existing(self, name: str) -> int:
        result = self._backend_call(
            "operation_failed",
            lambda: self._client.count(collection_name=name, exact=True),
        )
        value = result.count
        if type(value) is not int or value < 0:
            raise QdrantRecoveryError("operation_failed")
        return value

    def _embed(self, text: str) -> tuple[float, ...]:
        point: StoredPoint | None = None
        embedding_failed = False
        try:
            vector = self._embed_function(text)  # type: ignore[operator]
            point = StoredPoint(
                "00000000-0000-0000-0000-000000000000", vector, {}
            )
            validate_stored_point(point, vector_size=self._vector_size)
        except Exception:
            embedding_failed = True
        if embedding_failed or point is None:
            raise QdrantRecoveryError("invalid_point") from None
        return point.vector

    def _compensate_batch(self, name: str, point_ids: list[str]) -> bool:
        delete_failed = False
        try:
            self._client.delete(
                collection_name=name,
                points_selector=models.PointIdsList(points=point_ids),
                wait=True,
            )
        except Exception:
            delete_failed = True
        if delete_failed:
            return False

        verification_failed = False
        remaining: object = None
        try:
            remaining = self._client.retrieve(
                collection_name=name,
                ids=point_ids,
                with_payload=False,
                with_vectors=False,
            )
        except Exception:
            verification_failed = True
        return not verification_failed and type(remaining) is list and not remaining

    def _stored_point(self, record: object) -> StoredPoint:
        try:
            identifier = record.id  # type: ignore[attr-defined]
            vector = record.vector  # type: ignore[attr-defined]
            payload = record.payload  # type: ignore[attr-defined]
            if (
                type(identifier) is not str
                or type(vector) is not list
                or type(payload) is not dict
            ):
                raise TypeError
            self._point_id(identifier)
            point = StoredPoint(identifier, vector, payload)
            validate_stored_point(point, vector_size=self._vector_size)
        except (AttributeError, TypeError, ValueError, QdrantRecoveryError):
            raise QdrantRecoveryError("invalid_point") from None
        return point

    def _retrieval_hit(self, point: object) -> RetrievalHit:
        try:
            identifier = point.id  # type: ignore[attr-defined]
            score = point.score  # type: ignore[attr-defined]
            payload = point.payload  # type: ignore[attr-defined]
            if type(identifier) is not str or type(payload) is not dict:
                raise TypeError
            self._point_id(identifier)
            if set(payload.keys()) != _PAYLOAD_FIELDS:
                raise ValueError
            text = payload["_text"]
            chunk_id = payload["chunk_id"]
            content_hash = payload["content_hash"]
            metadata_hash = payload["metadata_hash"]
            if type(payload["document_id"]) is not str:
                raise TypeError
            if type(payload["source_uri_hash"]) is not str:
                raise TypeError
            if _SHA256_PATTERN.fullmatch(payload["source_uri_hash"]) is None:
                raise ValueError
            if payload["ingested_at_label"] != _INGESTED_AT_LABEL:
                raise ValueError
            hit = RetrievalHit(
                identifier, chunk_id, score, content_hash, metadata_hash, text
            )
            if not math.isfinite(hit.score):
                raise ValueError
        except (AttributeError, TypeError, ValueError, QdrantRecoveryError):
            raise QdrantRecoveryError("invalid_point") from None
        return hit

    def _backend_call(self, code: str, operation: Callable[[], _T]) -> _T:
        failed = False
        try:
            result = operation()
        except Exception:
            failed = True
            result = None
        if failed:
            raise QdrantRecoveryError(code) from None
        return result  # type: ignore[return-value]


def _thaw_json(value: Mapping[str, JSONValue]) -> dict[str, Any]:
    return {key: _thaw_json_value(item) for key, item in value.items()}


def _thaw_json_value(value: object) -> Any:
    if value is None or type(value) in (str, bool, int, float):
        return value
    if type(value) is tuple:
        return [_thaw_json_value(item) for item in value]
    if isinstance(value, Mapping):
        return {key: _thaw_json_value(item) for key, item in value.items()}
    raise TypeError("stored payload contains an invalid value")
