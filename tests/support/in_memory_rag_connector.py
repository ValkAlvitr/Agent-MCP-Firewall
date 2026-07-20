from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from uuid import UUID

from traceguard.qdrant_recovery import QdrantRecoveryError
from traceguard.rag_connector import (
    HashEmbedding,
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


class InMemoryRAGConnector:
    """Deterministic, process-local RAG connector used by backend contracts."""

    def __init__(
        self, *, vector_size: int, distance: str, embedding: object | None = None
    ) -> None:
        if type(vector_size) is not int or vector_size < 8 or vector_size > 4096:
            raise QdrantRecoveryError("invalid_point")
        if type(distance) is not str or distance != "cosine":
            raise ValueError("distance must be cosine")
        self._vector_size = vector_size
        self._distance = distance
        embedder = HashEmbedding(vector_size) if embedding is None else embedding
        try:
            embed_function = getattr(embedder, "embed")
        except Exception:
            raise ValueError("embedding must provide a callable embed") from None
        if not callable(embed_function):
            raise ValueError("embedding must provide a callable embed")
        self._embed_function = embed_function
        self._collections: dict[str, dict[str, StoredPoint]] = {}
        self._schemas: dict[str, tuple[int, str]] = {}

    @staticmethod
    def _collection_name(collection: str) -> str:
        if type(collection) is not str or _COLLECTION_PATTERN.fullmatch(collection) is None:
            raise QdrantRecoveryError("invalid_point")
        return collection

    def _collection(self, collection: str) -> dict[str, StoredPoint]:
        name = self._collection_name(collection)
        try:
            return self._collections[name]
        except KeyError:
            raise QdrantRecoveryError("collection_missing") from None

    @staticmethod
    def _query(query: str) -> None:
        if type(query) is not str or not query.strip() or "\0" in query:
            raise QdrantRecoveryError("invalid_point")

    def _embed(self, text: str) -> tuple[float, ...]:
        try:
            vector = tuple(self._embed_function(text))
            return validate_stored_point(
                StoredPoint("embedding", vector, {}), vector_size=self._vector_size
            ).vector
        except Exception:
            raise QdrantRecoveryError("invalid_point") from None

    @staticmethod
    def _validate_retrieval_payload(payload: object) -> Mapping:
        try:
            if not isinstance(payload, Mapping) or set(payload.keys()) != _PAYLOAD_FIELDS:
                raise ValueError
            if type(payload["document_id"]) is not str:
                raise TypeError
            if type(payload["source_uri_hash"]) is not str:
                raise TypeError
            if _SHA256_PATTERN.fullmatch(payload["source_uri_hash"]) is None:
                raise ValueError
            if payload["ingested_at_label"] != _INGESTED_AT_LABEL:
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise QdrantRecoveryError("invalid_point") from None
        return payload

    def ensure_collection(self, collection: str, *, vector_size: int, distance: str) -> None:
        name = self._collection_name(collection)
        if (type(vector_size) is not int or vector_size < 8 or vector_size > 4096
                or (vector_size, distance) != (self._vector_size, self._distance)):
            raise QdrantRecoveryError("collection_schema_mismatch")
        schema = (vector_size, distance)
        if name in self._schemas and self._schemas[name] != schema:
            raise QdrantRecoveryError("collection_schema_mismatch")
        self._schemas[name] = schema
        self._collections.setdefault(name, {})

    def ingest(self, collection: str, chunks: Sequence[RAGChunk]) -> tuple[str, ...]:
        points = self._collection(collection)
        try:
            values = validate_chunks(chunks)
            built = []
            for chunk in values:
                point_id = stable_point_id(collection, chunk.document_id, chunk.chunk_id)
                built.append((point_id, StoredPoint(
                    point_id,
                    self._embed(chunk.text),
                    {
                        "_text": chunk.text,
                        "document_id": chunk.document_id,
                        "chunk_id": chunk.chunk_id,
                        "source_uri_hash": canonical_sha256(chunk.source_uri),
                        "content_hash": canonical_sha256(chunk.text),
                        "metadata_hash": payload_hash(chunk.metadata),
                        "ingested_at_label": "deterministic_local_v1",
                    },
                )))
        except TypeError:
            raise QdrantRecoveryError("invalid_point") from None
        except ValueError as error:
            raise QdrantRecoveryError(
                "duplicate_identity"
                if str(error) == "duplicate chunk identity"
                else "invalid_point"
            ) from None
        ids = tuple(point_id for point_id, _ in built)
        if len(set(ids)) != len(ids) or any(point_id in points for point_id in ids):
            raise QdrantRecoveryError("duplicate_identity")
        points.update(built)
        return ids

    def retrieve(self, collection: str, query: str, *, limit: int) -> tuple[RetrievalHit, ...]:
        points = self._collection(collection)
        self._query(query)
        if type(limit) is not int or limit <= 0:
            raise QdrantRecoveryError("invalid_point")
        query_vector = self._embed(query)
        scored = []
        for point in points.values():
            query_norm = math.sqrt(sum(value * value for value in query_vector))
            point_norm = math.sqrt(sum(value * value for value in point.vector))
            score = 0.0 if query_norm == 0.0 or point_norm == 0.0 else (
                sum(left * right for left, right in zip(query_vector, point.vector))
                / (query_norm * point_norm)
            )
            if not math.isfinite(score):
                raise QdrantRecoveryError("invalid_point")
            payload = self._validate_retrieval_payload(point.payload)
            try:
                hit = RetrievalHit(
                    point.point_id, payload["chunk_id"], score,
                    payload["content_hash"], payload["metadata_hash"], payload["_text"],
                )
            except (KeyError, TypeError, ValueError):
                raise QdrantRecoveryError("invalid_point") from None
            scored.append(hit)
        scored.sort(key=lambda hit: (-hit.score, hit.point_id))
        return tuple(scored[:limit])

    def get_point(self, collection: str, point_id: str) -> StoredPoint | None:
        return self._collection(collection).get(self._point_id(point_id))

    @staticmethod
    def _point_id(point_id: str) -> str:
        if type(point_id) is not str:
            raise QdrantRecoveryError("invalid_point")
        try:
            parsed = UUID(point_id)
        except (ValueError, AttributeError):
            raise QdrantRecoveryError("invalid_point") from None
        if str(parsed) != point_id:
            raise QdrantRecoveryError("invalid_point")
        return point_id

    def upsert_point(self, collection: str, point: StoredPoint) -> None:
        points = self._collection(collection)
        try:
            validate_stored_point(point, vector_size=self._vector_size)
            vector_hash(point.vector)
            point_id = self._point_id(point.point_id)
        except (TypeError, ValueError):
            raise QdrantRecoveryError("invalid_point") from None
        points[point_id] = point

    def delete_point(self, collection: str, point_id: str) -> None:
        self._collection(collection).pop(self._point_id(point_id), None)

    def count(self, collection: str) -> int:
        return len(self._collection(collection))
