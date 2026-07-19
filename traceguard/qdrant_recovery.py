"""Local Qdrant recovery connector with per-instance thread serialization.

The lock protects operations using one connector instance. It is not a cross-process
transaction or a substitute for backend-level concurrency control.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Callable, Mapping, Sequence
from functools import wraps
from pathlib import Path
from threading import RLock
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
)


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


_T = TypeVar("_T")


def _serialized(operation: Callable[..., _T]) -> Callable[..., _T]:
    @wraps(operation)
    def locked(self: "QdrantLocalConnector", *args: Any, **kwargs: Any) -> _T:
        with self._lock:
            return operation(self, *args, **kwargs)

    return locked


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
            vector = self._embed(value.text)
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
        total = self._count_existing(name)
        if total == 0:
            return ()
        response = self._backend_call(
            "operation_failed",
            lambda: self._client.query_points(
                collection_name=name,
                query=list(vector),
                limit=total,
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
            id=identifier, vector=list(point.vector), payload=payload
        )
        self._backend_call(
            "operation_failed",
            lambda: self._client.upsert(
                collection_name=name, points=[qdrant_point], wait=True
            ),
        )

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
