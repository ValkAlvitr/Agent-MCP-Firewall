from __future__ import annotations

import os
import unittest

from qdrant_client import models
from traceguard.qdrant_recovery import QdrantRecoveryError
from traceguard.rag_connector import RAGChunk, StoredPoint, stable_point_id
from tests.test_rag_connector import (
    DeterministicEmbedding,
    RAGBackendContractTests,
)


REMOTE_URL = os.environ.get("TRACEGUARD_QDRANT_URL")


@unittest.skipUnless(
    REMOTE_URL,
    "set TRACEGUARD_QDRANT_URL to run the opt-in remote Qdrant contract",
)
class RemoteQdrantContractTests(RAGBackendContractTests):
    """The shared RAG contract exercised against an explicit remote endpoint."""

    __unittest_skip__ = False

    def setUp(self):
        self.collection = "traceguard-rag-contract"
        self.connector = self.backend_factory()
        self.connector.cleanup_owned_points(self.collection, "other")
        self.addCleanup(self._cleanup_connector)
        self.connector.ensure_collection(self.collection, vector_size=8, distance="cosine")

    def _cleanup_connector(self):
        self.connector.cleanup_owned_points(self.collection, "other")
        self.connector.close()

    def test_delete_rejects_noncanonical_uuid_without_backend_call(self):
        with self.assertRaises(QdrantRecoveryError) as raised:
            self.connector.delete_point(self.collection, "not-a-uuid")
        self.assertEqual(raised.exception.code, "invalid_point")

    def test_cleanup_deletes_only_points_owned_by_this_adapter(self):
        cleanup_collection = "traceguard-rag-cleanup-contract"
        self.connector.ensure_collection(cleanup_collection, vector_size=8, distance="cosine")
        self.addCleanup(lambda: self.connector._client.delete_collection(cleanup_collection))
        owned = self.connector.ingest(
            cleanup_collection,
            (RAGChunk("cleanup-owned", "chunk-1", "alpha", "memory://one", {}),),
        )[0]
        foreign = stable_point_id(cleanup_collection, "cleanup-foreign", "chunk-1")
        self.connector._client.upsert(
            collection_name=cleanup_collection,
            points=[models.PointStruct(id=foreign, vector=[0.0] * 8, payload={"_text": "foreign", "document_id": "cleanup-foreign", "chunk_id": "chunk-1", "source_uri_hash": "a" * 64, "content_hash": "b" * 64, "metadata_hash": "c" * 64, "ingested_at_label": "deterministic_local_v1", "_traceguard_test_owner": "caller-owned"})],
            wait=True,
        )
        self.connector.cleanup_owned_points(cleanup_collection)
        self.assertIsNone(self.connector.get_point(cleanup_collection, owned))
        self.assertIsNotNone(self.connector.get_point(cleanup_collection, foreign))

    def test_cleanup_follows_all_scroll_pages(self):
        cleanup_collection = "traceguard-rag-cleanup-pages"
        self.connector.ensure_collection(cleanup_collection, vector_size=8, distance="cosine")
        self.addCleanup(lambda: self.connector._client.delete_collection(cleanup_collection))
        chunks = tuple(
            RAGChunk("cleanup-pages", f"chunk-{index}", f"text-{index}", "memory://pages", {})
            for index in range(101)
        )
        point_ids = self.connector.ingest(cleanup_collection, chunks)

        self.connector.cleanup_owned_points(cleanup_collection)

        self.assertEqual(self.connector.count(cleanup_collection), 0)
        self.assertEqual(len(point_ids), 101)

    def test_cleanup_allows_a_different_adapter_instance_to_claim_owned_points(self):
        from tests.support.remote_qdrant_connector import RemoteQdrantConnector

        cleanup_collection = "traceguard-rag-cleanup-instances"
        self.connector.ensure_collection(cleanup_collection, vector_size=8, distance="cosine")
        self.addCleanup(lambda: self.connector._client.delete_collection(cleanup_collection))
        self.connector.ingest(
            cleanup_collection,
            (RAGChunk("cleanup-instance", "chunk-1", "alpha", "memory://one", {}),),
        )
        other = RemoteQdrantConnector(
            REMOTE_URL,
            api_key=os.environ.get("TRACEGUARD_QDRANT_API_KEY"),
            vector_size=8,
            distance="cosine",
            embedding=DeterministicEmbedding(),
        )
        self.addCleanup(other.close)

        other.cleanup_owned_points(cleanup_collection)

        self.assertEqual(other.count(cleanup_collection), 0)

    def test_point_operations_reject_non_string_ids_with_invalid_point(self):
        point = StoredPoint("00000000-0000-0000-0000-000000000001", (0.0,) * 8, {})
        for point_id in (1, True, object()):
            with self.subTest(operation="get", point_id=point_id):
                with self.assertRaises(QdrantRecoveryError) as raised:
                    self.connector.get_point(self.collection, point_id)
                self.assertEqual(raised.exception.code, "invalid_point")
            with self.subTest(operation="delete", point_id=point_id):
                with self.assertRaises(QdrantRecoveryError) as raised:
                    self.connector.delete_point(self.collection, point_id)
                self.assertEqual(raised.exception.code, "invalid_point")
            with self.subTest(operation="upsert", point_id=point_id):
                invalid_point = StoredPoint(point_id, point.vector, point.payload)
                with self.assertRaises(QdrantRecoveryError) as raised:
                    self.connector.upsert_point(self.collection, invalid_point)
                self.assertEqual(raised.exception.code, "invalid_point")

    @staticmethod
    def backend_factory():
        from tests.support.remote_qdrant_connector import RemoteQdrantConnector

        return RemoteQdrantConnector(
            REMOTE_URL,
            api_key=os.environ.get("TRACEGUARD_QDRANT_API_KEY"),
            vector_size=8,
            distance="cosine",
            embedding=DeterministicEmbedding(),
        )


if __name__ == "__main__":
    unittest.main()
