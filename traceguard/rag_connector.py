from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Protocol, TypeAlias
from uuid import NAMESPACE_URL, uuid5


JSONValue: TypeAlias = (
    None
    | bool
    | int
    | float
    | str
    | list["JSONValue"]
    | tuple["JSONValue", ...]
    | Mapping[str, "JSONValue"]
)


def _nonempty_string(value: object, *, field: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field} must be a string")
    if not value.strip():
        raise ValueError(f"{field} must not be empty")
    return value


def _identity_string(value: object, *, field: str) -> str:
    validated = _nonempty_string(value, field=field)
    if "\0" in validated:
        raise ValueError(f"{field} must not contain NUL")
    return validated


def _positive_int(value: object, *, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{field} must be an integer")
    if value <= 0:
        raise ValueError(f"{field} must be positive")
    return value


def _validated_vector(
    vector: Sequence[float], *, vector_size: int | None = None
) -> tuple[float, ...]:
    if isinstance(vector, (str, bytes)) or not isinstance(vector, Sequence):
        raise TypeError("vector must be a sequence")
    values: list[float] = []
    for index, value in enumerate(vector):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TypeError(f"vector[{index}] must be numeric")
        number = float(value)
        if not math.isfinite(number):
            raise ValueError(f"vector[{index}] must be finite")
        values.append(number)
    if not values:
        raise ValueError("vector must not be empty")
    if vector_size is not None:
        expected_size = _positive_int(vector_size, field="vector_size")
        if len(values) != expected_size:
            raise ValueError(
                f"vector dimension {len(values)} does not match {expected_size}"
            )
    return tuple(values)


def _freeze_json_value(value: object, *, path: str = "value") -> JSONValue:
    if value is None or isinstance(value, (str, bool)):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{path} must be finite")
        return value
    if isinstance(value, (list, tuple)):
        return tuple(
            _freeze_json_value(item, path=f"{path}[{index}]")
            for index, item in enumerate(value)
        )
    if isinstance(value, Mapping):
        normalized: dict[str, JSONValue] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"{path} keys must be strings")
            normalized[key] = _freeze_json_value(item, path=f"{path}.{key}")
        return MappingProxyType(normalized)
    raise TypeError(f"{path} contains a non-JSON value")


def _freeze_mapping(
    value: Mapping[str, JSONValue], *, field: str
) -> Mapping[str, JSONValue]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{field} must be a mapping")
    frozen = _freeze_json_value(value, path=field)
    if not isinstance(frozen, Mapping):
        raise TypeError(f"{field} must be a mapping")
    return frozen


@dataclass(frozen=True)
class RAGChunk:
    document_id: str
    chunk_id: str
    text: str
    source_uri: str
    metadata: Mapping[str, JSONValue]

    def __post_init__(self) -> None:
        _identity_string(self.document_id, field="document_id")
        _identity_string(self.chunk_id, field="chunk_id")
        _nonempty_string(self.text, field="text")
        _nonempty_string(self.source_uri, field="source_uri")
        object.__setattr__(
            self, "metadata", _freeze_mapping(self.metadata, field="metadata")
        )


@dataclass(frozen=True)
class StoredPoint:
    point_id: str
    vector: tuple[float, ...]
    payload: Mapping[str, JSONValue]

    def __post_init__(self) -> None:
        _identity_string(self.point_id, field="point_id")
        object.__setattr__(self, "vector", _validated_vector(self.vector))
        object.__setattr__(
            self, "payload", _freeze_mapping(self.payload, field="payload")
        )


@dataclass(frozen=True)
class RetrievalHit:
    point_id: str
    chunk_id: str
    score: float
    content_hash: str
    metadata_hash: str
    text: str

    def __post_init__(self) -> None:
        _identity_string(self.point_id, field="point_id")
        _identity_string(self.chunk_id, field="chunk_id")
        _nonempty_string(self.content_hash, field="content_hash")
        _nonempty_string(self.metadata_hash, field="metadata_hash")
        _nonempty_string(self.text, field="text")
        if isinstance(self.score, bool) or not isinstance(self.score, (int, float)):
            raise TypeError("score must be a real number")
        score = float(self.score)
        if not math.isfinite(score):
            raise ValueError("score must be finite")
        object.__setattr__(self, "score", score)


class RAGConnector(Protocol):
    def ensure_collection(
        self, collection: str, *, vector_size: int, distance: str
    ) -> None: ...

    def ingest(self, collection: str, chunks: Sequence[RAGChunk]) -> tuple[str, ...]: ...

    def retrieve(
        self, collection: str, query: str, *, limit: int
    ) -> tuple[RetrievalHit, ...]: ...

    def get_point(self, collection: str, point_id: str) -> StoredPoint | None: ...

    def upsert_point(self, collection: str, point: StoredPoint) -> None: ...

    def delete_point(self, collection: str, point_id: str) -> None: ...

    def count(self, collection: str) -> int: ...


def _canonical_json_value(value: object, *, path: str = "value") -> JSONValue:
    if value is None or isinstance(value, (str, bool)):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{path} must be finite")
        return value
    if isinstance(value, (list, tuple)):
        return [
            _canonical_json_value(item, path=f"{path}[{index}]")
            for index, item in enumerate(value)
        ]
    if isinstance(value, Mapping):
        normalized: dict[str, JSONValue] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"{path} keys must be strings")
            normalized[key] = _canonical_json_value(item, path=f"{path}.{key}")
        return normalized
    raise TypeError(f"{path} contains a non-JSON value")


def canonical_sha256(value: JSONValue | Mapping[str, JSONValue]) -> str:
    normalized = _canonical_json_value(value)
    encoded = json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def payload_hash(payload: Mapping[str, JSONValue]) -> str:
    if not isinstance(payload, Mapping):
        raise TypeError("payload must be a mapping")
    return canonical_sha256(payload)


def vector_hash(vector: Sequence[float]) -> str:
    return canonical_sha256(list(_validated_vector(vector)))


def stable_point_id(collection: str, document_id: str, chunk_id: str) -> str:
    identity = "\0".join(
        (
            _identity_string(collection, field="collection"),
            _identity_string(document_id, field="document_id"),
            _identity_string(chunk_id, field="chunk_id"),
        )
    )
    return str(uuid5(NAMESPACE_URL, identity))


def validate_chunks(chunks: Sequence[RAGChunk]) -> tuple[RAGChunk, ...]:
    if isinstance(chunks, (str, bytes)) or not isinstance(chunks, Sequence):
        raise TypeError("chunks must be a sequence")
    validated: list[RAGChunk] = []
    identities: set[tuple[str, str]] = set()
    for index, chunk in enumerate(chunks):
        if not isinstance(chunk, RAGChunk):
            raise TypeError(f"chunks[{index}] must be a RAGChunk")
        document_id = _identity_string(chunk.document_id, field="document_id")
        chunk_id = _identity_string(chunk.chunk_id, field="chunk_id")
        _nonempty_string(chunk.text, field="text")
        _nonempty_string(chunk.source_uri, field="source_uri")
        payload_hash(chunk.metadata)
        identity = (document_id, chunk_id)
        if identity in identities:
            raise ValueError(f"duplicate chunk identity: {document_id}/{chunk_id}")
        identities.add(identity)
        validated.append(chunk)
    return tuple(validated)


def validate_stored_point(point: StoredPoint, *, vector_size: int) -> StoredPoint:
    if not isinstance(point, StoredPoint):
        raise TypeError("point must be a StoredPoint")
    _nonempty_string(point.point_id, field="point_id")
    _validated_vector(point.vector, vector_size=vector_size)
    payload_hash(point.payload)
    return point


@dataclass(frozen=True)
class HashEmbedding:
    dimension: int

    def __post_init__(self) -> None:
        _positive_int(self.dimension, field="dimension")

    def embed(self, text: str) -> tuple[float, ...]:
        content = _nonempty_string(text, field="text").encode("utf-8")
        values: list[float] = []
        counter = 0
        maximum = float((1 << 64) - 1)
        while len(values) < self.dimension:
            digest = hashlib.sha256(content + counter.to_bytes(8, "big")).digest()
            counter += 1
            for offset in range(0, len(digest), 8):
                unsigned = int.from_bytes(digest[offset : offset + 8], "big")
                values.append((unsigned / maximum) * 2.0 - 1.0)
                if len(values) == self.dimension:
                    break
        norm = math.sqrt(sum(value * value for value in values))
        if not math.isfinite(norm) or norm == 0.0:
            raise ValueError("embedding normalization failed")
        return tuple(value / norm for value in values)
