from __future__ import annotations

import math
import unittest
from dataclasses import FrozenInstanceError
from hashlib import sha256
from uuid import UUID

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


class RAGConnectorContractTests(unittest.TestCase):
    def test_result_types_are_frozen(self):
        chunk = RAGChunk("doc-1", "chunk-1", "alpha", "memory://one", {})
        point = StoredPoint("point-1", (1.0,), {"text": "alpha"})
        hit = RetrievalHit("point-1", "chunk-1", 1.0, "content", "metadata", "alpha")

        for value, field_name in (
            (chunk, "text"),
            (point, "point_id"),
            (hit, "score"),
        ):
            with self.subTest(type=type(value).__name__):
                with self.assertRaises(FrozenInstanceError):
                    setattr(value, field_name, "changed")

    def test_point_identity_is_stable_uuid_and_bound_to_all_identity_fields(self):
        point_id = stable_point_id("active", "doc-1", "chunk-1")

        parsed = UUID(point_id)
        self.assertEqual(str(parsed), point_id)
        self.assertEqual(parsed.version, 5)
        self.assertEqual(point_id, stable_point_id("active", "doc-1", "chunk-1"))
        self.assertNotEqual(point_id, stable_point_id("quarantine", "doc-1", "chunk-1"))
        self.assertNotEqual(point_id, stable_point_id("active", "doc-2", "chunk-1"))
        self.assertNotEqual(point_id, stable_point_id("active", "doc-1", "chunk-2"))

    def test_point_identity_rejects_embedded_nul_collision_inputs(self):
        collision_inputs = (
            ("a\0b", "c", "d"),
            ("a", "b", "c\0d"),
            ("a", "b\0c", "d"),
        )

        for identity in collision_inputs:
            with self.subTest(identity=identity):
                with self.assertRaises(ValueError):
                    stable_point_id(*identity)

    def test_hashes_use_canonical_json(self):
        expected_payload_hash = sha256(b'{"a":{"value":true},"z":[2,1]}').hexdigest()
        self.assertEqual(
            canonical_sha256({"z": [2, 1], "a": {"value": True}}),
            expected_payload_hash,
        )
        self.assertEqual(payload_hash({"b": 2, "a": 1}), payload_hash({"a": 1, "b": 2}))
        self.assertEqual(vector_hash((0.25, -0.5)), vector_hash([0.25, -0.5]))
        self.assertNotEqual(vector_hash((0.25, -0.5)), vector_hash((-0.5, 0.25)))

    def test_hash_embedding_is_deterministic_finite_and_normalized(self):
        first = HashEmbedding(32).embed("alpha beta")
        second = HashEmbedding(32).embed("alpha beta")

        self.assertEqual(first, second)
        self.assertEqual(len(first), 32)
        self.assertTrue(all(math.isfinite(value) for value in first))
        self.assertTrue(math.isclose(math.sqrt(sum(value * value for value in first)), 1.0))
        self.assertNotEqual(first, HashEmbedding(32).embed("alpha gamma"))

    def test_hash_embedding_rejects_invalid_dimension_and_empty_text(self):
        for dimension in (0, -1, True, 1.5):
            with self.subTest(dimension=dimension):
                with self.assertRaises((TypeError, ValueError)):
                    HashEmbedding(dimension)  # type: ignore[arg-type]

        with self.assertRaises(ValueError):
            HashEmbedding(8).embed("")
        with self.assertRaises(ValueError):
            HashEmbedding(8).embed("   ")

    def test_validate_chunks_rejects_duplicate_document_chunk_identity(self):
        chunks = (
            RAGChunk("doc-1", "chunk-1", "alpha", "memory://one", {}),
            RAGChunk("doc-1", "chunk-1", "beta", "memory://two", {}),
        )

        with self.assertRaises(ValueError):
            validate_chunks(chunks)

    def test_validate_chunks_rejects_empty_or_invalid_scalars(self):
        valid = RAGChunk("doc-1", "chunk-1", "alpha", "memory://one", {})
        invalid_fields = (
            ("", "chunk-1", "alpha", "memory://one"),
            ("doc-1", "", "alpha", "memory://one"),
            ("doc-1", "chunk-1", "", "memory://one"),
            ("doc-1", "chunk-1", "   ", "memory://one"),
            ("doc-1", "chunk-1", "alpha", ""),
            ("doc\0one", "chunk-1", "alpha", "memory://one"),
            ("doc-1", "chunk\0one", "alpha", "memory://one"),
        )

        self.assertEqual(validate_chunks([valid]), (valid,))
        for fields in invalid_fields:
            with self.subTest(fields=fields):
                with self.assertRaises((TypeError, ValueError)):
                    RAGChunk(*fields, {})

    def test_chunk_metadata_is_a_recursive_immutable_snapshot(self):
        metadata = {"labels": ["original"], "nested": {"rank": 1}}
        chunk = RAGChunk("doc-1", "chunk-1", "alpha", "memory://one", metadata)

        metadata["labels"].append("mutated")
        metadata["nested"]["rank"] = 2
        self.assertEqual(payload_hash(chunk.metadata), payload_hash({
            "labels": ["original"],
            "nested": {"rank": 1},
        }))
        with self.assertRaises(TypeError):
            chunk.metadata["new"] = "value"  # type: ignore[index]
        with self.assertRaises(TypeError):
            chunk.metadata["nested"]["rank"] = 3  # type: ignore[index]
        with self.assertRaises(AttributeError):
            chunk.metadata["labels"].append("blocked")  # type: ignore[union-attr]

    def test_payload_validation_rejects_non_json_and_non_finite_values(self):
        invalid_payloads = (
            {"value": math.nan},
            {"value": math.inf},
            {"value": object()},
            {1: "non-string key"},
        )

        for payload in invalid_payloads:
            with self.subTest(payload=payload):
                with self.assertRaises((TypeError, ValueError)):
                    payload_hash(payload)  # type: ignore[arg-type]

    def test_stored_point_validation_rejects_non_finite_or_wrong_dimension_vector(self):
        valid = StoredPoint("point-1", (0.0, 1.0), {"text": "alpha"})
        self.assertIs(validate_stored_point(valid, vector_size=2), valid)

        for vector in ((math.nan, 1.0), (math.inf, 1.0), (1.0,)):
            with self.subTest(vector=vector):
                with self.assertRaises((TypeError, ValueError)):
                    validate_stored_point(
                        StoredPoint("point-1", vector, {"text": "alpha"}),
                        vector_size=2,
                    )

    def test_stored_point_takes_immutable_vector_and_payload_snapshots(self):
        vector = [0.0, 1.0]
        payload = {"text": "alpha", "attributes": {"labels": ["safe"]}}
        point = StoredPoint("point-1", vector, payload)  # type: ignore[arg-type]

        vector[0] = math.nan
        payload["attributes"]["labels"].append("mutated")
        self.assertEqual(point.vector, (0.0, 1.0))
        self.assertIsInstance(point.vector, tuple)
        self.assertEqual(
            payload_hash(point.payload),
            payload_hash({"text": "alpha", "attributes": {"labels": ["safe"]}}),
        )
        self.assertIs(validate_stored_point(point, vector_size=2), point)
        with self.assertRaises(TypeError):
            point.payload["text"] = "changed"  # type: ignore[index]
        with self.assertRaises(TypeError):
            point.payload["attributes"]["labels"] = []  # type: ignore[index]

    def test_retrieval_hit_rejects_invalid_scalars_and_non_finite_scores(self):
        valid = RetrievalHit("point-1", "chunk-1", 0.5, "content", "metadata", "alpha")
        self.assertEqual(valid.score, 0.5)

        invalid_values = (
            ("", "chunk-1", 0.5, "content", "metadata", "alpha"),
            ("point-1", "", 0.5, "content", "metadata", "alpha"),
            ("point-1", "chunk-1", 0.5, "", "metadata", "alpha"),
            ("point-1", "chunk-1", 0.5, "content", "", "alpha"),
            ("point-1", "chunk-1", 0.5, "content", "metadata", ""),
            ("point-1", "chunk-1", True, "content", "metadata", "alpha"),
            ("point-1", "chunk-1", math.nan, "content", "metadata", "alpha"),
            ("point-1", "chunk-1", math.inf, "content", "metadata", "alpha"),
            ("point-1", "chunk-1", "0.5", "content", "metadata", "alpha"),
        )
        for values in invalid_values:
            with self.subTest(values=values):
                with self.assertRaises((TypeError, ValueError)):
                    RetrievalHit(*values)  # type: ignore[arg-type]

    def test_boundary_validation_rejects_invalid_point_scalars_and_payload(self):
        invalid_values = (
            ("", (1.0,), {}),
            ("point-1", (True,), {}),
            ("point-1", (1.0,), {"nested": [math.nan]}),
        )

        for values in invalid_values:
            with self.subTest(values=values):
                with self.assertRaises((TypeError, ValueError)):
                    StoredPoint(*values)

        with self.assertRaises((TypeError, ValueError)):
            validate_stored_point(StoredPoint("point-1", (1.0,), {}), vector_size=0)


if __name__ == "__main__":
    unittest.main()
