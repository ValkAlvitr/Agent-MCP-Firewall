from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from uuid import uuid4
from uuid import UUID

from qdrant_client import QdrantClient, models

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
)

_TEST_RUN_OWNERS: set[str] = set()
_TEST_RUN_OWNED_IDS: set[tuple[str, str]] = set()

_COLLECTION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,254}")
_HASH = re.compile(r"[0-9a-f]{64}")
_PAYLOAD_FIELDS = frozenset({"_text", "document_id", "chunk_id", "source_uri_hash", "content_hash", "metadata_hash", "ingested_at_label"})


class RemoteQdrantConnector:
    """Test-only Qdrant HTTP adapter implementing the RAG backend contract."""

    def __init__(self, url: str, *, api_key: str | None, vector_size: int, distance: str, embedding: object | None = None):
        if type(url) is not str or not url.strip() or "\0" in url:
            raise QdrantRecoveryError("backend_unavailable")
        if type(vector_size) is not int or vector_size < 8 or vector_size > 4096 or distance != "cosine":
            raise QdrantRecoveryError("invalid_point")
        embedder = HashEmbedding(vector_size) if embedding is None else embedding
        embed = getattr(embedder, "embed", None)
        if not callable(embed):
            raise QdrantRecoveryError("invalid_point")
        try:
            self._client = QdrantClient(url=url, api_key=api_key, timeout=10.0)
        except Exception:
            raise QdrantRecoveryError("backend_unavailable") from None
        self._vector_size, self._distance, self._embed = vector_size, distance, embed
        self._closed = False
        self._ownership_marker = uuid4().hex
        _TEST_RUN_OWNERS.add(self._ownership_marker)

    def close(self):
        if not self._closed:
            self._client.close()
            self._closed = True

    def cleanup_owned_points(self, *collections: str):
        """Remove only deterministic IDs used by the shared contract fixtures."""
        for collection in collections:
            name = self._name(collection)
            if not self._call(lambda: self._client.collection_exists(name)):
                continue
            ids = []
            offset = None
            while True:
                records, offset = self._call(
                    lambda offset=offset: self._client.scroll(
                        name,
                        limit=100,
                        offset=offset,
                        with_payload=True,
                        with_vectors=False,
                    )
                )
                ids.extend(
                    str(record.id)
                    for record in records
                    if (name, str(record.id)) in _TEST_RUN_OWNED_IDS
                    and (record.payload or {}).get("_traceguard_test_owner") in _TEST_RUN_OWNERS
                )
                if offset is None:
                    break
            if ids:
                self._call(lambda: self._client.delete(collection_name=name, points_selector=models.PointIdsList(points=ids), wait=True))
                _TEST_RUN_OWNED_IDS.difference_update((name, point_id) for point_id in ids)

    def _call(self, function):
        if self._closed:
            raise QdrantRecoveryError("closed")
        try:
            return function()
        except QdrantRecoveryError:
            raise
        except Exception:
            raise QdrantRecoveryError("operation_failed") from None

    @staticmethod
    def _name(value: str) -> str:
        if type(value) is not str or _COLLECTION.fullmatch(value) is None:
            raise QdrantRecoveryError("invalid_point")
        return value

    def ensure_collection(self, collection: str, *, vector_size: int, distance: str):
        name = self._name(collection)
        if (vector_size, distance) != (self._vector_size, self._distance):
            raise QdrantRecoveryError("collection_schema_mismatch")
        if not self._call(lambda: self._client.collection_exists(name)):
            self._call(lambda: self._client.create_collection(collection_name=name, vectors_config=models.VectorParams(size=vector_size, distance=models.Distance.COSINE)))
            return
        info = self._call(lambda: self._client.get_collection(name))
        vectors = getattr(getattr(info.config, "params", None), "vectors", None)
        if not isinstance(vectors, models.VectorParams) or vectors.size != vector_size or vectors.distance != models.Distance.COSINE:
            raise QdrantRecoveryError("collection_schema_mismatch")

    def _require_collection(self, name):
        if not self._call(lambda: self._client.collection_exists(name)):
            raise QdrantRecoveryError("collection_missing")

    def _embed_point(self, text):
        try:
            vector = tuple(self._embed(text))
            return validate_stored_point(StoredPoint("embedding", vector, {}), vector_size=self._vector_size).vector
        except Exception:
            raise QdrantRecoveryError("invalid_point") from None

    def ingest(self, collection: str, chunks: Sequence[RAGChunk]) -> tuple[str, ...]:
        name = self._name(collection)
        try: values = validate_chunks(chunks)
        except ValueError as error: raise QdrantRecoveryError("duplicate_identity" if str(error) == "duplicate chunk identity" else "invalid_point") from None
        except TypeError: raise QdrantRecoveryError("invalid_point") from None
        self._require_collection(name)
        points, ids = [], []
        for chunk in values:
            point_id = stable_point_id(name, chunk.document_id, chunk.chunk_id)
            ids.append(point_id)
            points.append(models.PointStruct(id=point_id, vector=list(self._embed_point(chunk.text)), payload={"_text": chunk.text, "document_id": chunk.document_id, "chunk_id": chunk.chunk_id, "source_uri_hash": canonical_sha256(chunk.source_uri), "content_hash": canonical_sha256(chunk.text), "metadata_hash": payload_hash(chunk.metadata), "ingested_at_label": "deterministic_local_v1", "_traceguard_test_owner": self._ownership_marker}))
        if self._call(lambda: self._client.retrieve(collection_name=name, ids=ids, with_payload=False, with_vectors=False)):
            raise QdrantRecoveryError("duplicate_identity")
        self._call(lambda: self._client.upsert(collection_name=name, points=points, wait=True))
        _TEST_RUN_OWNED_IDS.update((name, point_id) for point_id in ids)
        return tuple(ids)

    def get_point(self, collection, point_id):
        name = self._name(collection)
        self._point_id(point_id)
        self._require_collection(name)
        records = self._call(lambda: self._client.retrieve(collection_name=name, ids=[point_id], with_payload=True, with_vectors=True))
        if not records: return None
        raw = records[0]
        payload = dict(raw.payload or {})
        payload.pop("_traceguard_test_owner", None)
        return StoredPoint(str(raw.id), tuple(raw.vector), payload)

    def upsert_point(self, collection, point):
        name = self._name(collection)
        try: validate_stored_point(point, vector_size=self._vector_size)
        except (TypeError, ValueError): raise QdrantRecoveryError("invalid_point") from None
        self._point_id(point.point_id)
        self._require_collection(name)
        payload = dict(point.payload)
        payload["_traceguard_test_owner"] = self._ownership_marker
        self._call(lambda: self._client.upsert(collection_name=name, points=[models.PointStruct(id=point.point_id, vector=list(point.vector), payload=payload)], wait=True))
        _TEST_RUN_OWNED_IDS.add((name, point.point_id))

    def delete_point(self, collection, point_id):
        name = self._name(collection)
        self._point_id(point_id)
        self._require_collection(name)
        self._call(lambda: self._client.delete(collection_name=name, points_selector=models.PointIdsList(points=[point_id]), wait=True))
        _TEST_RUN_OWNED_IDS.discard((name, point_id))

    def count(self, collection):
        name = self._name(collection); self._require_collection(name)
        return int(self._call(lambda: self._client.count(collection_name=name, exact=True)).count)

    def retrieve(self, collection, query, *, limit):
        name = self._name(collection)
        if type(query) is not str or not query.strip() or "\0" in query or type(limit) is not int or limit <= 0: raise QdrantRecoveryError("invalid_point")
        self._require_collection(name)
        response = self._call(lambda: self._client.query_points(collection_name=name, query=list(self._embed_point(query)), limit=limit, with_payload=True, with_vectors=False))
        hits = []
        for raw in response.points:
            payload = dict(raw.payload or {})
            payload.pop("_traceguard_test_owner", None)
            if set(payload) != _PAYLOAD_FIELDS or type(payload.get("document_id")) is not str or type(payload.get("source_uri_hash")) is not str or _HASH.fullmatch(payload.get("source_uri_hash", "")) is None or payload.get("ingested_at_label") != "deterministic_local_v1": raise QdrantRecoveryError("invalid_point")
            hits.append(RetrievalHit(str(raw.id), payload["chunk_id"], float(raw.score), payload["content_hash"], payload["metadata_hash"], payload["_text"]))
        return tuple(sorted(hits, key=lambda hit: (-hit.score, hit.point_id))[:limit])

    @staticmethod
    def _point_id(value: object) -> str:
        if type(value) is not str:
            raise QdrantRecoveryError("invalid_point")
        try:
            parsed = UUID(value)
        except (ValueError, TypeError, AttributeError):
            raise QdrantRecoveryError("invalid_point") from None
        if str(parsed) != value:
            raise QdrantRecoveryError("invalid_point")
        return value
