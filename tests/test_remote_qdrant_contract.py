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
