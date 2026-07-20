from __future__ import annotations

import math
import tempfile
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
from traceguard.qdrant_recovery import QdrantLocalConnector, QdrantRecoveryError


CONTENT_HASH = "a" * 64
METADATA_HASH = "b" * 64


class DeterministicEmbedding:
    def embed(self, text):
        return {
            "alpha": (1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            "beta": (0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            "query": (1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
        }[text]


class RAGConnectorContractTests(unittest.TestCase):
    def test_result_types_are_frozen(self):
        chunk = RAGChunk("doc-1", "chunk-1", "alpha", "memory://one", {})
        point = StoredPoint("point-1", (1.0,), {"text": "alpha"})
        hit = RetrievalHit(
            "point-1", "chunk-1", 1.0, CONTENT_HASH, METADATA_HASH, "alpha"
        )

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

    def test_deterministic_values_match_golden_contract(self):
        self.assertEqual(
            stable_point_id("active", "doc-1", "chunk-1"),
            "2c25cdbb-a734-5109-9cfd-970338bd99f0",
        )
        self.assertEqual(
            canonical_sha256({"z": [2, 1], "a": {"value": True}}),
            "877b8296822e80fa78dfc05c96e00c566fe874b85978194dfaa4d6993f2616db",
        )
        self.assertEqual(
            vector_hash((0.25, -0.5)),
            "142fb69aac596bc34cde65dc92a29b4753db80f3c0461e2a3c068298e0f64b6c",
        )
        self.assertEqual(
            HashEmbedding(4).embed("alpha beta"),
            (
                -0.5751047922298408,
                -0.5249813052494093,
                -0.4672969456388483,
                -0.4186677342350388,
            ),
        )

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
        private_identity = "private-customer-document"
        chunks = (
            RAGChunk(private_identity, "chunk-1", "alpha", "memory://one", {}),
            RAGChunk(private_identity, "chunk-1", "beta", "memory://two", {}),
        )

        with self.assertRaises(ValueError) as raised:
            validate_chunks(chunks)
        self.assertEqual(str(raised.exception), "duplicate chunk identity")
        self.assertNotIn(private_identity, str(raised.exception))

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

    def test_validation_errors_do_not_echo_payload_keys(self):
        private_key = "private-customer-secret-key"

        with self.assertRaises(ValueError) as raised:
            payload_hash({private_key: math.nan})
        self.assertNotIn(private_key, str(raised.exception))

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
        valid = RetrievalHit(
            "point-1", "chunk-1", 0.5, CONTENT_HASH, METADATA_HASH, "alpha"
        )
        self.assertEqual(valid.score, 0.5)

        invalid_values = (
            ("", "chunk-1", 0.5, CONTENT_HASH, METADATA_HASH, "alpha"),
            ("point-1", "", 0.5, CONTENT_HASH, METADATA_HASH, "alpha"),
            ("point-1", "chunk-1", 0.5, "", METADATA_HASH, "alpha"),
            ("point-1", "chunk-1", 0.5, CONTENT_HASH, "", "alpha"),
            ("point-1", "chunk-1", 0.5, CONTENT_HASH, METADATA_HASH, ""),
            ("point-1", "chunk-1", True, CONTENT_HASH, METADATA_HASH, "alpha"),
            ("point-1", "chunk-1", math.nan, CONTENT_HASH, METADATA_HASH, "alpha"),
            ("point-1", "chunk-1", math.inf, CONTENT_HASH, METADATA_HASH, "alpha"),
            ("point-1", "chunk-1", "0.5", CONTENT_HASH, METADATA_HASH, "alpha"),
        )
        for values in invalid_values:
            with self.subTest(values=values):
                with self.assertRaises((TypeError, ValueError)):
                    RetrievalHit(*values)  # type: ignore[arg-type]

    def test_retrieval_hit_requires_canonical_sha256_hashes(self):
        invalid_hashes = (
            "raw private secret",
            "<script>alert(1)</script>",
            "A" * 64,
            "a" * 63,
            "a" * 65,
        )
        for value in invalid_hashes:
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as raised:
                    RetrievalHit(
                        "point-1", "chunk-1", 0.5, value, METADATA_HASH, "alpha"
                    )
                self.assertNotIn(value, str(raised.exception))

    def test_builtin_subclasses_are_rejected_without_running_hooks(self):
        hooks: list[str] = []

        class HostileStr(str):
            def strip(self, *args, **kwargs):
                hooks.append("str.strip")
                raise AssertionError("hook executed")

            def encode(self, *args, **kwargs):
                hooks.append("str.encode")
                raise AssertionError("hook executed")

        class HostileInt(int):
            def __le__(self, other):
                hooks.append("int.le")
                raise AssertionError("hook executed")

        class HostileFloat(float):
            def __float__(self):
                hooks.append("float.float")
                raise AssertionError("hook executed")

        class HostileDict(dict):
            def items(self):
                hooks.append("dict.items")
                raise AssertionError("hook executed")

        class HostileList(list):
            def __iter__(self):
                hooks.append("list.iter")
                raise AssertionError("hook executed")

        class HostileTuple(tuple):
            def __iter__(self):
                hooks.append("tuple.iter")
                raise AssertionError("hook executed")

        hostile_calls = (
            lambda: stable_point_id(HostileStr("active"), "doc", "chunk"),
            lambda: HashEmbedding(HostileInt(4)),
            lambda: HashEmbedding(4).embed(HostileStr("alpha")),
            lambda: canonical_sha256(HostileStr("alpha")),
            lambda: canonical_sha256(HostileInt(1)),
            lambda: canonical_sha256(HostileFloat(1.0)),
            lambda: canonical_sha256(HostileDict(value=1)),
            lambda: canonical_sha256(HostileList([1])),
            lambda: payload_hash(HostileDict(value=1)),
            lambda: vector_hash(HostileList([1.0])),
            lambda: vector_hash(HostileTuple((1.0,))),
            lambda: vector_hash([HostileFloat(1.0)]),
            lambda: RAGChunk("doc", "chunk", "text", "uri", HostileDict()),
            lambda: StoredPoint("point", HostileList([1.0]), {}),
            lambda: StoredPoint("point", (1.0,), HostileDict()),
            lambda: validate_chunks(HostileList([])),
        )
        for call in hostile_calls:
            with self.subTest(call=call):
                with self.assertRaises((TypeError, ValueError)):
                    call()
        self.assertEqual(hooks, [])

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


class RAGBackendContractTests(unittest.TestCase):
    """Shared behavior contract run by each backend factory subclass."""

    __unittest_skip__ = True
    backend_factory = None

    def setUp(self):
        self.assertIsNotNone(self.backend_factory)
        self.connector = self.backend_factory()
        self.addCleanup(self._cleanup_connector)
        self.collection = "contract"
        self.connector.ensure_collection(self.collection, vector_size=8, distance="cosine")

    def _cleanup_connector(self):
        close = getattr(self.connector, "close", None)
        try:
            if close is not None:
                close()
        finally:
            tempdir = getattr(self.connector, "_contract_tempdir", None)
            if tempdir is not None:
                tempdir.cleanup()

    def test_lifecycle_ingest_retrieve_get_and_delete(self):
        chunks = (RAGChunk("doc-1", "chunk-1", "alpha", "memory://one", {}),)
        ids = self.connector.ingest(self.collection, chunks)
        self.assertEqual(len(ids), 1)
        self.assertEqual(self.connector.count(self.collection), 1)
        self.assertIsNotNone(self.connector.get_point(self.collection, ids[0]))
        self.assertEqual(len(self.connector.retrieve(self.collection, "alpha", limit=1)), 1)
        self.connector.delete_point(self.collection, ids[0])
        self.assertIsNone(self.connector.get_point(self.collection, ids[0]))
        self.assertEqual(self.connector.count(self.collection), 0)

    def test_duplicate_identity_is_rejected_before_mutation(self):
        chunk = RAGChunk("doc-1", "chunk-1", "alpha", "memory://one", {})
        self.connector.ingest(self.collection, (chunk,))
        with self.assertRaises(QdrantRecoveryError) as raised:
            self.connector.ingest(self.collection, (chunk,))
        self.assertEqual(raised.exception.code, "duplicate_identity")
        self.assertEqual(self.connector.count(self.collection), 1)

    def test_retrieval_limit_is_bounded(self):
        chunks = tuple(RAGChunk("doc-1", f"chunk-{i}", "alpha", "memory://one", {}) for i in range(3))
        self.connector.ingest(self.collection, chunks)
        self.assertEqual(len(self.connector.retrieve(self.collection, "alpha", limit=2)), 2)

    def test_retrieval_is_sorted_by_score_then_point_id(self):
        chunks = (
            RAGChunk("doc-1", "chunk-high", "alpha", "memory://one", {}),
            RAGChunk("doc-1", "chunk-tie-b", "beta", "memory://one", {}),
            RAGChunk("doc-1", "chunk-tie-a", "beta", "memory://one", {}),
        )
        self.connector.ingest(self.collection, chunks)
        hits = self.connector.retrieve(self.collection, "alpha", limit=3)
        self.assertEqual(len(hits), 3)
        self.assertGreater(hits[0].score, hits[1].score)
        self.assertEqual(hits[1].score, hits[2].score)
        expected_tie_ids = sorted(
            (
                stable_point_id(self.collection, "doc-1", "chunk-tie-b"),
                stable_point_id(self.collection, "doc-1", "chunk-tie-a"),
            )
        )
        self.assertEqual(
            [hits[1].point_id, hits[2].point_id],
            expected_tie_ids,
        )

    def test_upsert_replaces_point(self):
        point_id = self.connector.ingest(
            self.collection, (RAGChunk("doc-1", "chunk-1", "alpha", "memory://one", {}),)
        )[0]
        replacement = StoredPoint(point_id, (0.0,) * 8, {"text": "replacement"})
        self.connector.upsert_point(self.collection, replacement)
        self.assertEqual(self.connector.get_point(self.collection, point_id), replacement)
        self.assertEqual(self.connector.count(self.collection), 1)

    def test_collections_are_isolated(self):
        other = "other"
        self.connector.ensure_collection(other, vector_size=8, distance="cosine")
        point_id = self.connector.ingest(
            self.collection, (RAGChunk("doc-1", "chunk-1", "alpha", "memory://one", {}),)
        )[0]
        self.connector.ingest(other, (RAGChunk("doc-2", "chunk-1", "beta", "memory://two", {}),))
        self.connector.delete_point(self.collection, point_id)
        self.assertEqual(self.connector.count(self.collection), 0)
        self.assertEqual(self.connector.count(other), 1)

    def test_shared_deterministic_embedding_contract_matches_local_backends(self):
        chunks = (
            RAGChunk("doc-1", "chunk-alpha", "alpha", "memory://one", {"rank": 1}),
            RAGChunk("doc-1", "chunk-beta", "beta", "memory://one", {"rank": 2}),
        )
        self.connector.ingest(self.collection, chunks)
        hits = self.connector.retrieve(self.collection, "query", limit=1)

        self.assertEqual(
            tuple(point.point_id for point in (
                self.connector.get_point(self.collection, point_id)
                for point_id in (
                    stable_point_id(self.collection, chunk.document_id, chunk.chunk_id)
                    for chunk in chunks
                )
            ) if point is not None),
            tuple(stable_point_id(self.collection, chunk.document_id, chunk.chunk_id) for chunk in chunks),
        )
        self.assertEqual(self.connector.count(self.collection), 2)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].point_id, stable_point_id(self.collection, "doc-1", "chunk-alpha"))
        self.assertEqual(hits[0].chunk_id, "chunk-alpha")
        self.assertEqual(hits[0].score, 1.0)
        self.assertEqual(hits[0].content_hash, canonical_sha256("alpha"))
        self.assertEqual(hits[0].metadata_hash, payload_hash({"rank": 1}))

    def test_new_in_memory_connector_starts_empty_and_isolated(self):
        from tests.support.in_memory_rag_connector import InMemoryRAGConnector

        first = InMemoryRAGConnector(vector_size=8, distance="cosine", embedding=DeterministicEmbedding())
        second = InMemoryRAGConnector(vector_size=8, distance="cosine", embedding=DeterministicEmbedding())
        first.ensure_collection(self.collection, vector_size=8, distance="cosine")
        second.ensure_collection(self.collection, vector_size=8, distance="cosine")
        first.ingest(self.collection, (RAGChunk("doc", "chunk", "alpha", "memory://one", {}),))

        self.assertEqual(second.count(self.collection), 0)
        self.assertEqual(first.count(self.collection), 1)

    def test_shared_failure_boundaries_have_stable_codes(self):
        with self.assertRaises(QdrantRecoveryError) as raised:
            self.connector.ensure_collection(self.collection, vector_size=16, distance="cosine")
        self.assertEqual(raised.exception.code, "collection_schema_mismatch")

        with self.assertRaises(QdrantRecoveryError) as raised:
            self.connector.retrieve(self.collection, "query", limit=0)
        self.assertEqual(raised.exception.code, "invalid_point")

        with self.assertRaises(QdrantRecoveryError) as raised:
            self.connector.count("missing")
        self.assertEqual(raised.exception.code, "collection_missing")


class RAGBackendEquivalenceTests(unittest.TestCase):
    def test_qdrant_local_and_in_memory_have_identical_deterministic_results(self):
        from tests.support.in_memory_rag_connector import InMemoryRAGConnector

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        embedding = DeterministicEmbedding()
        qdrant = QdrantLocalConnector(
            directory.name, vector_size=8, distance="cosine", embedding=embedding
        )
        qdrant_close = getattr(qdrant, "close", None)
        if qdrant_close is not None:
            self.addCleanup(qdrant_close)
        in_memory = InMemoryRAGConnector(
            vector_size=8, distance="cosine", embedding=embedding
        )
        in_memory_close = getattr(in_memory, "close", None)
        if in_memory_close is not None:
            self.addCleanup(in_memory_close)
        backends = (qdrant, in_memory)
        for backend in backends:
            backend.ensure_collection("equivalence", vector_size=8, distance="cosine")

        chunks = (
            RAGChunk("doc", "alpha", "alpha", "memory://one", {"rank": 1}),
            RAGChunk("doc", "beta", "beta", "memory://one", {"rank": 2}),
        )
        ids = tuple(backend.ingest("equivalence", chunks) for backend in backends)
        hits = tuple(backend.retrieve("equivalence", "query", limit=1) for backend in backends)

        self.assertEqual(ids[0], ids[1])
        self.assertEqual(tuple(len(result) for result in hits), (1, 1))
        self.assertEqual(tuple(hit.point_id for hit in hits[0]), tuple(hit.point_id for hit in hits[1]))
        self.assertEqual(tuple(hit.score for hit in hits[0]), tuple(hit.score for hit in hits[1]))
        self.assertEqual(
            tuple((hit.content_hash, hit.metadata_hash) for hit in hits[0]),
            tuple((hit.content_hash, hit.metadata_hash) for hit in hits[1]),
        )
        self.assertEqual(tuple(backend.count("equivalence") for backend in backends), (2, 2))

class QdrantRAGBackendContractTests(RAGBackendContractTests):
    __unittest_skip__ = False

    @staticmethod
    def backend_factory():
        directory = tempfile.TemporaryDirectory()
        try:
            connector = QdrantLocalConnector(
                directory.name,
                vector_size=8,
                distance="cosine",
                embedding=DeterministicEmbedding(),
            )
        except Exception:
            directory.cleanup()
            raise
        connector._contract_tempdir = directory
        return connector


class InMemoryRAGBackendContractTests(RAGBackendContractTests):
    __unittest_skip__ = False

    @staticmethod
    def backend_factory():
        try:
            from tests.support.in_memory_rag_connector import InMemoryRAGConnector
        except ModuleNotFoundError as error:
            if error.name not in {
                "tests.support.in_memory_rag_connector",
                "tests.support",
            }:
                raise
            raise AssertionError(
                "Task 1 contract is red: implement tests.support.in_memory_rag_connector in Task 2"
            ) from error
        return InMemoryRAGConnector(
            vector_size=8, distance="cosine", embedding=DeterministicEmbedding()
        )

    def test_retrieve_rejects_malformed_stored_point_payload_without_leaking_it(self):
        point_id = stable_point_id(self.collection, "doc-1", "chunk-1")
        valid_payload = {
            "_text": "alpha",
            "document_id": "doc-1",
            "chunk_id": "chunk-1",
            "source_uri_hash": "c" * 64,
            "content_hash": CONTENT_HASH,
            "metadata_hash": METADATA_HASH,
            "ingested_at_label": "deterministic_local_v1",
        }
        malformed_payloads = (
            {**valid_payload, "unexpected_secret": "private-value"},
            {key: value for key, value in valid_payload.items() if key != "document_id"},
            {**valid_payload, "document_id": 42},
            {**valid_payload, "source_uri_hash": "private-source"},
            {**valid_payload, "content_hash": "private-content"},
            {**valid_payload, "metadata_hash": "private-metadata"},
            {**valid_payload, "_text": 42},
            {**valid_payload, "ingested_at_label": "private-label"},
        )

        for payload in malformed_payloads:
            with self.subTest(payload=payload):
                self.connector.upsert_point(
                    self.collection, StoredPoint(point_id, (1.0,) + (0.0,) * 7, payload)
                )
                with self.assertRaises(QdrantRecoveryError) as raised:
                    self.connector.retrieve(self.collection, "alpha", limit=1)
                self.assertEqual(raised.exception.code, "invalid_point")
                self.assertNotIn("private", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
