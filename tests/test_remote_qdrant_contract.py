from __future__ import annotations

import os
import unittest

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
        self.connector.close()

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
