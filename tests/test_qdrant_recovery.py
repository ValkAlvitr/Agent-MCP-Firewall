from __future__ import annotations

import json
import math
from dataclasses import FrozenInstanceError, replace
import unittest
import warnings
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread
from unittest.mock import patch

from qdrant_client import QdrantClient, models

from traceguard.qdrant_recovery import (
    QdrantLocalConnector,
    QdrantRecoveryError,
    RecoveryExecutor,
    RecoveryResult,
    load_qdrant_recovery_config,
    normalize_qdrant_recovery_config,
    qdrant_recovery_config_provenance,
)
from traceguard.rag_connector import (
    RAGChunk,
    StoredPoint,
    payload_hash,
    stable_point_id,
    vector_hash,
)
from traceguard.store import AuditStore


PAYLOAD_KEYS = {
    "_text",
    "document_id",
    "chunk_id",
    "source_uri_hash",
    "content_hash",
    "metadata_hash",
    "ingested_at_label",
}


def valid_config() -> dict[str, object]:
    return {
        "schema_version": "qdrant_rag_recovery_config.v1",
        "storage_mode": "local_persistent",
        "active_collection": "traceguard_active",
        "quarantine_collection": "traceguard_quarantine",
        "vector_size": 8,
        "distance": "cosine",
        "quarantine_policy": "copy_verify_delete",
        "review_actions": ["approve_restore", "confirm_delete"],
    }


def chunk(
    document_id: str = "doc-a",
    chunk_id: str = "chunk-a",
    text: str = "release checklist",
) -> RAGChunk:
    return RAGChunk(
        document_id,
        chunk_id,
        text,
        "memory://private/source",
        {"private_note": "customer-secret", "rank": 1},
    )


def recovery_payload(*, chunk_id: str, text: str) -> dict[str, object]:
    return {
        "_text": text,
        "document_id": "doc-manual",
        "chunk_id": chunk_id,
        "source_uri_hash": "a" * 64,
        "content_hash": "b" * 64,
        "metadata_hash": "c" * 64,
        "ingested_at_label": "deterministic_local_v1",
    }


class QdrantRecoveryConfigTests(unittest.TestCase):
    def test_normalize_and_load_exact_config(self):
        expected = valid_config()
        self.assertEqual(normalize_qdrant_recovery_config(expected), expected)

        with TemporaryDirectory() as directory:
            path = Path(directory, "config.json")
            path.write_text(json.dumps(expected), encoding="utf-8")
            self.assertEqual(load_qdrant_recovery_config(path), expected)

    def test_config_rejects_missing_unknown_and_non_object(self):
        missing = valid_config()
        del missing["distance"]
        unknown = valid_config()
        unknown["private-customer-field"] = True

        for value in (missing, unknown, [], None):
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(ValueError) as raised:
                    normalize_qdrant_recovery_config(value)
                self.assertNotIn("private-customer-field", str(raised.exception))

    def test_config_rejects_unsupported_fixed_taxonomy(self):
        invalid = (
            ("schema_version", "future-private-schema"),
            ("storage_mode", "https://private-qdrant"),
            ("distance", "dot"),
            ("quarantine_policy", "delete_first"),
            ("review_actions", ["confirm_delete", "approve_restore"]),
            ("review_actions", ["approve_restore"]),
        )
        for field, value in invalid:
            with self.subTest(field=field):
                payload = valid_config()
                payload[field] = value
                with self.assertRaises(ValueError) as raised:
                    normalize_qdrant_recovery_config(payload)
                self.assertNotIn(str(value), str(raised.exception))

    def test_config_rejects_invalid_collection_names_or_equal_names(self):
        for name in ("", " private", "private/name", ".private", "a" * 256):
            with self.subTest(name=name):
                payload = valid_config()
                payload["active_collection"] = name
                with self.assertRaises(ValueError) as raised:
                    normalize_qdrant_recovery_config(payload)
                if name:
                    self.assertNotIn(name, str(raised.exception))

        payload = valid_config()
        payload["quarantine_collection"] = payload["active_collection"]
        with self.assertRaises(ValueError):
            normalize_qdrant_recovery_config(payload)

    def test_config_vector_size_requires_exact_bounded_int(self):
        for value in (True, 8.0, 7, 4097):
            with self.subTest(value=value):
                payload = valid_config()
                payload["vector_size"] = value
                with self.assertRaises(ValueError):
                    normalize_qdrant_recovery_config(payload)

    def test_config_rejects_builtin_subclasses_without_running_hooks(self):
        hooks: list[str] = []

        class HostileDict(dict):
            def keys(self):
                hooks.append("dict.keys")
                raise AssertionError("hook executed")

            def __iter__(self):
                hooks.append("dict.iter")
                raise AssertionError("hook executed")

        class HostileStr(str):
            armed = False

            def strip(self):
                hooks.append("str.strip")
                raise AssertionError("hook executed")

            def __hash__(self):
                if not self.armed:
                    return str.__hash__(self)
                hooks.append("str.hash")
                raise AssertionError("hook executed")

        class HostileInt(int):
            def __lt__(self, other):
                hooks.append("int.lt")
                raise AssertionError("hook executed")

        class HostileList(list):
            def __iter__(self):
                hooks.append("list.iter")
                raise AssertionError("hook executed")

        calls = []
        hostile_payload = HostileDict(valid_config())
        calls.append(lambda: normalize_qdrant_recovery_config(hostile_payload))
        hostile_key_payload = valid_config()
        schema = hostile_key_payload.pop("schema_version")
        hostile_key = HostileStr("schema_version")
        hostile_key_payload[hostile_key] = schema
        hostile_key.armed = True
        hooks.clear()
        calls.append(lambda: normalize_qdrant_recovery_config(hostile_key_payload))
        for field, value in (
            ("active_collection", HostileStr("private")),
            ("vector_size", HostileInt(8)),
            ("review_actions", HostileList(["approve_restore", "confirm_delete"])),
        ):
            payload = valid_config()
            payload[field] = value
            calls.append(
                lambda payload=payload: normalize_qdrant_recovery_config(payload)
            )

        for call in calls:
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(hooks, [])

    def test_config_provenance_contains_only_safe_fixed_fields_and_hashes(self):
        config = valid_config()
        provenance = qdrant_recovery_config_provenance(config)
        encoded = json.dumps(provenance, sort_keys=True)

        self.assertEqual(provenance["schema_version"], "qdrant_rag_recovery_config.v1")
        self.assertEqual(len(provenance["active_collection_hash"]), 64)
        self.assertEqual(len(provenance["quarantine_collection_hash"]), 64)
        self.assertEqual(
            provenance["review_actions"], ["approve_restore", "confirm_delete"]
        )
        self.assertNotIn("traceguard_active", encoded)
        self.assertNotIn("traceguard_quarantine", encoded)
        self.assertNotIn("storage_path", encoded)

    def test_load_failure_is_stable_and_does_not_echo_path(self):
        private_path = "/private/customer/config.json"
        with self.assertRaises(ValueError) as raised:
            load_qdrant_recovery_config(private_path)
        self.assertEqual(str(raised.exception), "config could not be loaded")
        self.assertNotIn(private_path, str(raised.exception))


class QdrantLocalConnectorTests(unittest.TestCase):
    def assert_safe_operation_error(
        self,
        error: QdrantRecoveryError,
        *,
        code: str,
        message: str,
        sentinel: str,
    ) -> None:
        self.assertEqual(error.code, code)
        self.assertEqual(str(error), message)
        exposed = repr((error, error.args, vars(error)))
        self.assertNotIn(sentinel, exposed)
        self.assertEqual(vars(error), {"code": code})
        self.assertIsNone(error.__cause__)
        self.assertIsNone(error.__context__)

    def assert_safe_embedding_error(
        self, error: QdrantRecoveryError, sentinel: str
    ) -> None:
        self.assert_safe_operation_error(
            error,
            code="invalid_point",
            message="Qdrant operation input or point is invalid",
            sentinel=sentinel,
        )

    def test_embedding_property_failure_is_contained_during_construction(self):
        sentinel = "raw-customer-identifier"

        class PropertyFailure:
            @property
            def embed(self):
                raise RuntimeError(sentinel)

        with TemporaryDirectory() as directory:
            with self.assertRaises(QdrantRecoveryError) as raised:
                QdrantLocalConnector(
                    directory,
                    vector_size=8,
                    distance="cosine",
                    embedding=PropertyFailure(),
                )
        self.assert_safe_embedding_error(raised.exception, sentinel)

    def test_embedding_runtime_failure_is_contained_during_ingest(self):
        sentinel = "token-private-ingest-value"

        class RuntimeFailure:
            @property
            def embed(self):
                def fail(text: str):
                    raise RuntimeError(sentinel)

                return fail

        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory,
                vector_size=8,
                distance="cosine",
                embedding=RuntimeFailure(),
            )
            connector.ensure_collection("active", vector_size=8, distance="cosine")
            with self.assertRaises(QdrantRecoveryError) as raised:
                connector.ingest("active", (chunk(),))
            connector.close()
        self.assert_safe_embedding_error(raised.exception, sentinel)

    def test_embedding_value_failure_is_contained_during_retrieve(self):
        sentinel = "file:///private/customer/retrieve"

        class ValueFailure:
            @property
            def embed(self):
                def fail(text: str):
                    raise ValueError(sentinel)

                return fail

        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory,
                vector_size=8,
                distance="cosine",
                embedding=ValueFailure(),
            )
            connector.ensure_collection("active", vector_size=8, distance="cosine")
            with self.assertRaises(QdrantRecoveryError) as raised:
                connector.retrieve("active", "query", limit=1)
            connector.close()
        self.assert_safe_embedding_error(raised.exception, sentinel)

    def test_ensure_collection_creates_collection_and_rejects_schema_mismatch(self):
        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory, vector_size=8, distance="cosine"
            )
            connector.ensure_collection("active", vector_size=8, distance="cosine")
            self.assertEqual(connector.count("active"), 0)
            with self.assertRaises(QdrantRecoveryError) as size_error:
                connector.ensure_collection("active", vector_size=9, distance="cosine")
            self.assertEqual(size_error.exception.code, "collection_schema_mismatch")
            with self.assertRaises(QdrantRecoveryError) as distance_error:
                connector.ensure_collection("active", vector_size=8, distance="dot")
            self.assertEqual(
                distance_error.exception.code, "collection_schema_mismatch"
            )
            connector.close()

    def test_existing_local_collection_schema_is_checked(self):
        with TemporaryDirectory() as directory:
            raw = QdrantClient(path=directory)
            raw.create_collection(
                collection_name="active",
                vectors_config=models.VectorParams(
                    size=9, distance=models.Distance.COSINE
                ),
            )
            raw.close()

            connector = QdrantLocalConnector(
                directory, vector_size=8, distance="cosine"
            )
            with self.assertRaises(QdrantRecoveryError) as raised:
                connector.ensure_collection("active", vector_size=8, distance="cosine")
            self.assertEqual(raised.exception.code, "collection_schema_mismatch")
            connector.close()

    def test_ingest_uses_stable_ids_and_safe_payload(self):
        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory, vector_size=8, distance="cosine"
            )
            connector.ensure_collection("active", vector_size=8, distance="cosine")
            point_ids = connector.ingest("active", (chunk(),))

            self.assertEqual(
                point_ids, (stable_point_id("active", "doc-a", "chunk-a"),)
            )
            point = connector.get_point("active", point_ids[0])
            self.assertIsNotNone(point)
            assert point is not None
            self.assertEqual(len(point.vector), 8)
            self.assertEqual(set(point.payload), PAYLOAD_KEYS)
            self.assertEqual(point.payload["_text"], "release checklist")
            self.assertEqual(point.payload["document_id"], "doc-a")
            self.assertEqual(point.payload["chunk_id"], "chunk-a")
            self.assertEqual(
                point.payload["ingested_at_label"], "deterministic_local_v1"
            )
            for field in ("source_uri_hash", "content_hash", "metadata_hash"):
                self.assertRegex(point.payload[field], r"^[0-9a-f]{64}$")
            self.assertNotIn("source_uri", point.payload)
            self.assertNotIn("metadata", point.payload)
            self.assertNotIn("memory://private/source", repr(dict(point.payload)))
            self.assertNotIn("customer-secret", repr(dict(point.payload)))
            connector.close()

    def test_batch_duplicate_rejected_without_partial_write(self):
        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory, vector_size=8, distance="cosine"
            )
            connector.ensure_collection("active", vector_size=8, distance="cosine")
            duplicate = (chunk(text="first"), chunk(text="second"))

            with self.assertRaises(QdrantRecoveryError) as raised:
                connector.ingest("active", duplicate)
            self.assertEqual(raised.exception.code, "duplicate_identity")
            self.assertEqual(connector.count("active"), 0)
            connector.close()

    def test_existing_duplicate_rejected_without_partial_write(self):
        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory, vector_size=8, distance="cosine"
            )
            connector.ensure_collection("active", vector_size=8, distance="cosine")
            connector.ingest("active", (chunk(),))

            with self.assertRaises(QdrantRecoveryError) as raised:
                connector.ingest(
                    "active",
                    (chunk("doc-new", "chunk-new", "new"), chunk(text="duplicate")),
                )
            self.assertEqual(raised.exception.code, "duplicate_identity")
            self.assertEqual(connector.count("active"), 1)
            self.assertIsNone(
                connector.get_point(
                    "active", stable_point_id("active", "doc-new", "chunk-new")
                )
            )
            connector.close()

    def test_concurrent_duplicate_ingest_has_one_winner(self):
        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory, vector_size=8, distance="cosine"
            )
            connector.ensure_collection("active", vector_size=8, distance="cosine")
            original_retrieve = connector._client.retrieve
            first_waiting = Event()
            second_seen = Event()
            call_lock = Lock()
            precheck_calls = 0

            def coordinated_retrieve(*args, **kwargs):
                nonlocal precheck_calls
                result = original_retrieve(*args, **kwargs)
                with call_lock:
                    precheck_calls += 1
                    call_number = precheck_calls
                if call_number == 1:
                    first_waiting.set()
                    second_seen.wait(0.5)
                elif call_number == 2:
                    second_seen.set()
                return result

            connector._client.retrieve = coordinated_retrieve
            start = Event()
            successes: list[tuple[str, ...]] = []
            failures: list[Exception] = []

            def ingest_same_identity() -> None:
                start.wait()
                try:
                    successes.append(
                        connector.ingest(
                            "active", (chunk("private-document", "same", "text"),)
                        )
                    )
                except Exception as error:
                    failures.append(error)

            threads = [Thread(target=ingest_same_identity) for _ in range(2)]
            for thread in threads:
                thread.start()
            start.set()
            for thread in threads:
                thread.join(3)

            self.assertTrue(all(not thread.is_alive() for thread in threads))
            self.assertEqual(len(successes), 1)
            self.assertEqual(len(failures), 1)
            self.assertIsInstance(failures[0], QdrantRecoveryError)
            duplicate = failures[0]
            assert isinstance(duplicate, QdrantRecoveryError)
            self.assert_safe_operation_error(
                duplicate,
                code="duplicate_identity",
                message="Qdrant point identity already exists",
                sentinel="private-document",
            )
            self.assertEqual(connector.count("active"), 1)
            connector.close()

    def test_partial_batch_upsert_is_compensated(self):
        sentinel = "private-partial-upsert-token"
        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory, vector_size=8, distance="cosine"
            )
            connector.ensure_collection("active", vector_size=8, distance="cosine")
            original_upsert = connector._client.upsert

            def partial_upsert(*args, **kwargs):
                points = kwargs["points"]
                original_upsert(
                    collection_name=kwargs["collection_name"],
                    points=[points[0]],
                    wait=True,
                )
                raise RuntimeError(sentinel)

            connector._client.upsert = partial_upsert
            with self.assertRaises(QdrantRecoveryError) as raised:
                connector.ingest(
                    "active",
                    (
                        chunk("doc-one", "chunk-one", "one"),
                        chunk("doc-two", "chunk-two", "two"),
                    ),
                )
            self.assert_safe_operation_error(
                raised.exception,
                code="operation_failed",
                message="Qdrant operation failed",
                sentinel=sentinel,
            )
            self.assertEqual(connector.count("active"), 0)
            connector.close()

    def test_partial_batch_delete_failure_is_ambiguous(self):
        sentinel = "file:///private/compensation-delete"
        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory, vector_size=8, distance="cosine"
            )
            connector.ensure_collection("active", vector_size=8, distance="cosine")
            original_upsert = connector._client.upsert

            def partial_upsert(*args, **kwargs):
                points = kwargs["points"]
                original_upsert(
                    collection_name=kwargs["collection_name"],
                    points=[points[0]],
                    wait=True,
                )
                raise RuntimeError("raw-upsert-failure")

            connector._client.upsert = partial_upsert
            connector._client.delete = lambda *args, **kwargs: (_ for _ in ()).throw(
                RuntimeError(sentinel)
            )
            with self.assertRaises(QdrantRecoveryError) as raised:
                connector.ingest(
                    "active",
                    (
                        chunk("doc-one", "chunk-one", "one"),
                        chunk("doc-two", "chunk-two", "two"),
                    ),
                )
            self.assert_safe_operation_error(
                raised.exception,
                code="partial_write_ambiguous",
                message="Qdrant batch write outcome is ambiguous",
                sentinel=sentinel,
            )
            self.assertEqual(connector.count("active"), 1)
            connector.close()

    def test_partial_batch_absence_verification_failure_is_ambiguous(self):
        sentinel = "private-verification-result"
        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory, vector_size=8, distance="cosine"
            )
            connector.ensure_collection("active", vector_size=8, distance="cosine")
            original_upsert = connector._client.upsert
            original_retrieve = connector._client.retrieve
            retrieve_calls = 0

            def partial_upsert(*args, **kwargs):
                points = kwargs["points"]
                original_upsert(
                    collection_name=kwargs["collection_name"],
                    points=[points[0]],
                    wait=True,
                )
                raise RuntimeError("raw-upsert-failure")

            def false_presence(*args, **kwargs):
                nonlocal retrieve_calls
                retrieve_calls += 1
                if retrieve_calls == 1:
                    return original_retrieve(*args, **kwargs)
                return [sentinel]

            connector._client.upsert = partial_upsert
            connector._client.retrieve = false_presence
            with self.assertRaises(QdrantRecoveryError) as raised:
                connector.ingest(
                    "active",
                    (
                        chunk("doc-one", "chunk-one", "one"),
                        chunk("doc-two", "chunk-two", "two"),
                    ),
                )
            self.assert_safe_operation_error(
                raised.exception,
                code="partial_write_ambiguous",
                message="Qdrant batch write outcome is ambiguous",
                sentinel=sentinel,
            )
            connector._client.retrieve = original_retrieve
            self.assertEqual(connector.count("active"), 0)
            connector.close()

    def test_retrieve_is_ordered_limited_and_returns_safe_shape(self):
        class FixedEmbedding:
            def embed(self, text: str) -> tuple[float, ...]:
                return (1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)

        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory, vector_size=8, distance="cosine", embedding=FixedEmbedding()
            )
            connector.ensure_collection("active", vector_size=8, distance="cosine")
            for point_id, score_axis, chunk_id in (
                ("00000000-0000-0000-0000-000000000001", 0.8, "lower"),
                ("00000000-0000-0000-0000-000000000002", 1.0, "higher"),
                ("00000000-0000-0000-0000-000000000003", -1.0, "lowest"),
            ):
                connector.upsert_point(
                    "active",
                    StoredPoint(
                        point_id,
                        (
                            score_axis,
                            math.sqrt(max(0.0, 1.0 - score_axis**2)),
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                        ),
                        recovery_payload(chunk_id=chunk_id, text=f"text-{chunk_id}"),
                    ),
                )

            hits = connector.retrieve("active", "query", limit=2)
            self.assertEqual([hit.chunk_id for hit in hits], ["higher", "lower"])
            self.assertEqual(len(hits), 2)
            self.assertTrue(hits[0].score >= hits[1].score)
            self.assertEqual(hits[0].text, "text-higher")
            self.assertEqual(hits[0].content_hash, "b" * 64)
            self.assertEqual(hits[0].metadata_hash, "c" * 64)
            connector.close()

    def test_retrieve_uses_bounded_backend_top_k(self):
        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(directory, vector_size=8, distance="cosine")
            connector.ensure_collection("active", vector_size=8, distance="cosine")
            for index in range(5):
                connector.upsert_point(
                    "active",
                    StoredPoint(
                        f"00000000-0000-0000-0000-00000000000{index + 1}",
                        (1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
                        recovery_payload(chunk_id=f"bounded-{index}", text="bounded"),
                    ),
                )
            original = connector._client.query_points
            observed = []

            def bounded_query(**kwargs):
                observed.append(kwargs["limit"])
                return original(**kwargs)

            with patch.object(connector._client, "query_points", bounded_query):
                hits = connector.retrieve("active", "query", limit=2)
            self.assertEqual(len(hits), 2)
            self.assertEqual(observed, [2])
            connector.close()

    def test_get_missing_delete_and_count(self):
        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory, vector_size=8, distance="cosine"
            )
            connector.ensure_collection("active", vector_size=8, distance="cosine")
            point_id = connector.ingest("active", (chunk(),))[0]
            self.assertEqual(connector.count("active"), 1)
            self.assertIsNone(
                connector.get_point("active", "00000000-0000-0000-0000-000000000099")
            )
            connector.delete_point("active", point_id)
            self.assertEqual(connector.count("active"), 0)
            self.assertIsNone(connector.get_point("active", point_id))
            connector.close()

    def test_missing_collection_has_stable_error(self):
        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory, vector_size=8, distance="cosine"
            )
            private_collection = "private-customer-collection"
            for operation in (
                lambda: connector.count(private_collection),
                lambda: connector.get_point(
                    private_collection, "00000000-0000-0000-0000-000000000001"
                ),
                lambda: connector.retrieve(
                    private_collection, "private query", limit=1
                ),
            ):
                with self.subTest(operation=operation):
                    with self.assertRaises(QdrantRecoveryError) as raised:
                        operation()
                    self.assertEqual(raised.exception.code, "collection_missing")
                    self.assertNotIn(private_collection, str(raised.exception))
            connector.close()

    def test_invalid_boundaries_fail_with_safe_codes(self):
        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory, vector_size=8, distance="cosine"
            )
            connector.ensure_collection("active", vector_size=8, distance="cosine")
            private_value = "private/customer/value"
            operations = (
                lambda: connector.count(private_value),
                lambda: connector.retrieve("active", private_value, limit=0),
                lambda: connector.get_point("active", private_value),
                lambda: connector.upsert_point(
                    "active", StoredPoint("point", (1.0,), {})
                ),
            )
            for operation in operations:
                with self.subTest(operation=operation):
                    with self.assertRaises(QdrantRecoveryError) as raised:
                        operation()
                    self.assertEqual(raised.exception.code, "invalid_point")
                    self.assertNotIn(private_value, str(raised.exception))
            connector.close()

    def test_retrieve_rejects_malformed_stored_payload(self):
        class FixedEmbedding:
            def embed(self, text: str) -> tuple[float, ...]:
                return (1.0,) * 8

        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory, vector_size=8, distance="cosine", embedding=FixedEmbedding()
            )
            connector.ensure_collection("active", vector_size=8, distance="cosine")
            connector.upsert_point(
                "active",
                StoredPoint(
                    "00000000-0000-0000-0000-000000000001", (1.0,) * 8, {"_text": "raw"}
                ),
            )
            with self.assertRaises(QdrantRecoveryError) as raised:
                connector.retrieve("active", "query", limit=1)
            self.assertEqual(raised.exception.code, "invalid_point")
            connector.close()

    def test_close_is_idempotent_and_operations_after_close_are_rejected(self):
        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory, vector_size=8, distance="cosine"
            )
            connector.close()
            connector.close()
            with self.assertRaises(QdrantRecoveryError) as raised:
                connector.count("active")
            self.assertEqual(raised.exception.code, "closed")

    def test_close_failure_is_retryable_and_fails_operations_closed(self):
        sentinel = "token-private-close-failure"
        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory, vector_size=8, distance="cosine"
            )
            connector.ensure_collection("active", vector_size=8, distance="cosine")
            point_id = connector.ingest("active", (chunk(),))[0]
            original_close = connector._client.close
            close_calls = 0

            def flaky_close():
                nonlocal close_calls
                close_calls += 1
                if close_calls == 1:
                    raise RuntimeError(sentinel)
                return original_close()

            connector._client.close = flaky_close
            try:
                with self.assertRaises(QdrantRecoveryError) as raised:
                    connector.close()
                self.assert_safe_operation_error(
                    raised.exception,
                    code="operation_failed",
                    message="Qdrant operation failed",
                    sentinel=sentinel,
                )
                with self.assertRaises(QdrantRecoveryError) as rejected:
                    connector.count("active")
                self.assertEqual(rejected.exception.code, "close_failed")

                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", ResourceWarning)
                    with self.assertRaises(QdrantRecoveryError) as locked:
                        QdrantLocalConnector(
                            directory, vector_size=8, distance="cosine"
                        )
                self.assertEqual(locked.exception.code, "backend_unavailable")

                connector.close()
                connector.close()
                reopened = QdrantLocalConnector(
                    directory, vector_size=8, distance="cosine"
                )
                try:
                    self.assertIsNotNone(reopened.get_point("active", point_id))
                finally:
                    reopened.close()
            finally:
                original_close()

    def test_close_and_reopen_preserves_storage(self):
        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory, vector_size=8, distance="cosine"
            )
            connector.ensure_collection("active", vector_size=8, distance="cosine")
            point_id = connector.ingest("active", (chunk(),))[0]
            connector.close()

            reopened = QdrantLocalConnector(directory, vector_size=8, distance="cosine")
            point = reopened.get_point("active", point_id)
            self.assertIsNotNone(point)
            self.assertEqual(reopened.count("active"), 1)
            reopened.close()

    def test_backend_initialization_error_does_not_echo_storage_path(self):
        with TemporaryDirectory() as directory:
            private_path = Path(directory, "private-customer-storage")
            private_path.write_text("not a directory", encoding="utf-8")
            with self.assertRaises(QdrantRecoveryError) as raised:
                QdrantLocalConnector(private_path, vector_size=8, distance="cosine")
            self.assertEqual(raised.exception.code, "backend_unavailable")
            self.assertNotIn(str(private_path), str(raised.exception))
            self.assertIsNone(raised.exception.__cause__)


class DelegatingFaultConnector:
    def __init__(self, base: QdrantLocalConnector) -> None:
        self.base = base
        self.faults: dict[str, list[object]] = {}
        self.calls: list[str] = []
        self.counts: dict[str, int] = {}

    def inject(self, operation: str, *actions: object) -> None:
        self.faults.setdefault(operation, []).extend(actions)

    def _call(self, operation: str, delegate, *args):
        self.calls.append(operation)
        self.counts[operation] = self.counts.get(operation, 0) + 1
        actions = self.faults.get(operation, [])
        if actions:
            action = actions.pop(0)
            if isinstance(action, BaseException):
                raise action
            if callable(action):
                return action(*args)
            return action
        return delegate(*args)

    def get_point(self, collection: str, point_id: str):
        return self._call(
            f"get:{collection}", self.base.get_point, collection, point_id
        )

    def upsert_point(self, collection: str, point: StoredPoint) -> None:
        return self._call(
            f"upsert:{collection}", self.base.upsert_point, collection, point
        )

    def upsert_point_if_absent(
        self,
        collection: str,
        point: StoredPoint,
        *,
        expected_vector_hash: str,
        expected_payload_hash: str,
    ) -> str:
        return self._call(
            f"upsert_if_absent:{collection}",
            lambda bound_collection, bound_point, bound_vector, bound_payload: (
                self.base.upsert_point_if_absent(
                    bound_collection,
                    bound_point,
                    expected_vector_hash=bound_vector,
                    expected_payload_hash=bound_payload,
                )
            ),
            collection,
            point,
            expected_vector_hash,
            expected_payload_hash,
        )

    def delete_point(self, collection: str, point_id: str) -> None:
        return self._call(
            f"delete:{collection}", self.base.delete_point, collection, point_id
        )

    def delete_point_if_matches(
        self,
        collection: str,
        point_id: str,
        *,
        vector_hash_value: str,
        payload_hash_value: str,
    ) -> str:
        return self._call(
            f"delete_if_matches:{collection}",
            lambda bound_collection, bound_point_id, bound_vector, bound_payload: (
                self.base.delete_point_if_matches(
                    bound_collection,
                    bound_point_id,
                    vector_hash_value=bound_vector,
                    payload_hash_value=bound_payload,
                )
            ),
            collection,
            point_id,
            vector_hash_value,
            payload_hash_value,
        )


class ConditionalDeleteTests(unittest.TestCase):
    def test_delete_point_if_matches_has_fixed_ownership_outcomes(self):
        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory, vector_size=8, distance="cosine"
            )
            connector.ensure_collection("active", vector_size=8, distance="cosine")
            point_id = stable_point_id("active", "conditional", "delete")
            point = StoredPoint(
                point_id,
                (1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
                recovery_payload(chunk_id="conditional", text="private text"),
            )
            connector.upsert_point("active", point)

            mismatch = connector.delete_point_if_matches(
                "active",
                point_id,
                vector_hash_value="b" * 64,
                payload_hash_value=payload_hash(point.payload),
            )
            self.assertEqual(mismatch, "mismatch")
            self.assertIsNotNone(connector.get_point("active", point_id))
            deleted = connector.delete_point_if_matches(
                "active",
                point_id,
                vector_hash_value=vector_hash(point.vector),
                payload_hash_value=payload_hash(point.payload),
            )
            self.assertEqual(deleted, "deleted")
            self.assertEqual(
                connector.delete_point_if_matches(
                    "active",
                    point_id,
                    vector_hash_value=vector_hash(point.vector),
                    payload_hash_value=payload_hash(point.payload),
                ),
                "missing",
            )
            connector.close()

    def test_conditional_delete_validates_hashes_and_disambiguates_exception(self):
        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory, vector_size=8, distance="cosine"
            )
            connector.ensure_collection("active", vector_size=8, distance="cosine")
            point_id = stable_point_id("active", "conditional", "exception")
            point = StoredPoint(
                point_id,
                (1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
                recovery_payload(chunk_id="exception", text="private text"),
            )
            connector.upsert_point("active", point)
            with self.assertRaises(QdrantRecoveryError) as raised:
                connector.delete_point_if_matches(
                    "active",
                    point_id,
                    vector_hash_value="A" * 64,
                    payload_hash_value=payload_hash(point.payload),
                )
            self.assertEqual(raised.exception.code, "invalid_point")
            self.assertIsNone(raised.exception.__cause__)
            self.assertIsNone(raised.exception.__context__)

            raw_delete = connector._client.delete

            def delete_then_raise(*args, **kwargs):
                raw_delete(*args, **kwargs)
                raise RuntimeError("private post-delete exception")

            connector._client.delete = delete_then_raise
            self.assertEqual(
                connector.delete_point_if_matches(
                    "active",
                    point_id,
                    vector_hash_value=vector_hash(point.vector),
                    payload_hash_value=payload_hash(point.payload),
                ),
                "deleted",
            )
            connector.close()

    def test_conditional_delete_serializes_replacement_on_same_connector(self):
        with TemporaryDirectory() as directory:
            connector = QdrantLocalConnector(
                directory, vector_size=8, distance="cosine"
            )
            connector.ensure_collection("active", vector_size=8, distance="cosine")
            point_id = stable_point_id("active", "conditional", "race")
            original = StoredPoint(
                point_id,
                (1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
                recovery_payload(chunk_id="original", text="original private"),
            )
            replacement = StoredPoint(
                point_id,
                (0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
                recovery_payload(chunk_id="replacement", text="replacement private"),
            )
            connector.upsert_point("active", original)
            entered = Event()
            release = Event()
            raw_delete = connector._client.delete

            def blocking_delete(*args, **kwargs):
                entered.set()
                release.wait(5)
                return raw_delete(*args, **kwargs)

            connector._client.delete = blocking_delete
            outcomes: list[str] = []
            delete_thread = Thread(
                target=lambda: outcomes.append(
                    connector.delete_point_if_matches(
                        "active",
                        point_id,
                        vector_hash_value=vector_hash(original.vector),
                        payload_hash_value=payload_hash(original.payload),
                    )
                )
            )
            replace_thread = Thread(
                target=lambda: connector.upsert_point("active", replacement)
            )
            delete_thread.start()
            self.assertTrue(entered.wait(2))
            replace_thread.start()
            self.assertTrue(replace_thread.is_alive())
            release.set()
            delete_thread.join(5)
            replace_thread.join(5)

            self.assertEqual(outcomes, ["deleted"])
            self.assertEqual(connector.get_point("active", point_id), replacement)
            connector.close()


class RecoveryExecutorTests(unittest.TestCase):
    active = "customer_active_723"
    quarantine = "customer_quarantine_723"
    migration_id = "migration-1"
    reason = "rag_poisoning"
    evidence_hash = "a" * 64

    def setUp(self):
        self.directory = TemporaryDirectory()
        self.base = QdrantLocalConnector(
            self.directory.name, vector_size=8, distance="cosine"
        )
        for collection in (self.active, self.quarantine):
            self.base.ensure_collection(collection, vector_size=8, distance="cosine")
        self.point_id = stable_point_id(self.active, "doc-manual", "chunk-recovery")
        self.original = StoredPoint(
            self.point_id,
            (1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            recovery_payload(chunk_id="chunk-recovery", text="private token text"),
        )
        self.base.upsert_point(self.active, self.original)
        self.connector = DelegatingFaultConnector(self.base)
        self.executor = RecoveryExecutor(
            self.connector,
            active_collection=self.active,
            quarantine_collection=self.quarantine,
        )

    def tearDown(self):
        self.base.close()
        self.directory.cleanup()

    def run_quarantine(self, **overrides):
        values = {
            "point_id": self.point_id,
            "reason": self.reason,
            "evidence_hash": self.evidence_hash,
            "migration_id": self.migration_id,
        }
        values.update(overrides)
        return self.executor.quarantine(**values)

    def assert_active_original(self):
        self.assertEqual(self.base.get_point(self.active, self.point_id), self.original)

    def assert_safe_result(self, result: RecoveryResult):
        exposed = repr(result)
        for secret in (
            self.active,
            self.quarantine,
            self.point_id,
            self.migration_id,
            "private token text",
            "memory://private/source",
            "customer-secret",
        ):
            self.assertNotIn(secret, exposed)
        self.assertEqual(len(result.migration_id_hash), 64)
        self.assertEqual(len(result.point_id_hash), 64)
        with self.assertRaises(FrozenInstanceError):
            result.state = "deleted"

    def test_success_uses_copy_verify_delete_absence_order(self):
        result = self.run_quarantine()

        self.assertEqual(result.state, "quarantined")
        self.assertEqual(result.outcome, "completed")
        self.assertIsNone(result.error_code)
        self.assertEqual(
            self.connector.calls,
            [
                f"get:{self.active}",
                f"upsert:{self.quarantine}",
                f"get:{self.quarantine}",
                f"delete_if_matches:{self.active}",
            ],
        )
        self.assertEqual(
            tuple((entry["stage"], entry["status"]) for entry in result.audit),
            (
                ("active_lookup", "succeeded"),
                ("quarantine_upsert", "succeeded"),
                ("quarantine_verify", "succeeded"),
                ("active_delete", "succeeded"),
            ),
        )
        self.assertIsNone(self.base.get_point(self.active, self.point_id))
        copied = self.base.get_point(self.quarantine, self.point_id)
        self.assertIsNotNone(copied)
        assert copied is not None
        self.assertEqual(copied.vector, self.original.vector)
        expected = dict(self.original.payload)
        expected.update(
            {
                "original_collection": self.active,
                "original_point_id": self.point_id,
                "quarantine_reason": self.reason,
                "quarantine_evidence_hash": self.evidence_hash,
                "disposition": "pending_review",
                "migration_id": self.migration_id,
            }
        )
        self.assertEqual(dict(copied.payload), expected)
        self.assert_safe_result(result)

    def test_nested_payload_is_preserved_in_quarantine(self):
        nested_id = stable_point_id(self.active, "doc-nested", "chunk-nested")
        nested_payload = recovery_payload(
            chunk_id="chunk-nested", text="nested private text"
        )
        nested_payload["nested"] = {
            "labels": ["alpha", {"rank": 2}],
            "flags": {"reviewed": False},
        }
        nested = StoredPoint(nested_id, self.original.vector, nested_payload)
        self.base.upsert_point(self.active, nested)

        result = self.run_quarantine(
            point_id=nested_id, migration_id="migration-nested"
        )

        self.assertEqual(result.state, "quarantined")
        copied = self.base.get_point(self.quarantine, nested_id)
        self.assertIsNotNone(copied)
        assert copied is not None
        self.assertEqual(
            copied.payload["nested"], nested.payload["nested"]
        )

    def test_quarantine_write_failure_preserves_active_and_is_safe(self):
        sentinel = "raw exception private token /private/path"
        self.connector.inject(f"upsert:{self.quarantine}", RuntimeError(sentinel))

        result = self.run_quarantine()

        self.assertEqual(
            (result.state, result.outcome, result.error_code),
            ("failed_closed", "failed_closed", "quarantine_write_failed"),
        )
        self.assert_active_original()
        self.assertIsNone(self.base.get_point(self.quarantine, self.point_id))
        self.assertNotIn(f"delete_if_matches:{self.active}", self.connector.calls)
        self.assertNotIn(sentinel, repr(result))
        self.assert_safe_result(result)

    def test_quarantine_write_then_raise_exact_copy_continues(self):
        def write_then_raise(collection, point):
            self.base.upsert_point(collection, point)
            raise RuntimeError("private post-commit exception")

        self.connector.inject(f"upsert:{self.quarantine}", write_then_raise)

        result = self.run_quarantine()

        self.assertEqual(result.state, "quarantined")
        self.assertEqual(result.outcome, "completed")
        self.assertIsNone(self.base.get_point(self.active, self.point_id))
        self.assertIsNotNone(self.base.get_point(self.quarantine, self.point_id))

    def test_quarantine_write_readback_ambiguous_retries_same_migration(self):
        self.connector.inject(
            f"upsert:{self.quarantine}", RuntimeError("private write exception")
        )
        self.connector.inject(
            f"get:{self.quarantine}", RuntimeError("private readback exception")
        )

        first = self.run_quarantine()

        self.assertEqual(first.state, "copy_pending")
        self.assertEqual(first.error_code, "quarantine_write_ambiguous")
        retry = self.run_quarantine()
        self.assertEqual(retry.state, "quarantined")
        self.assertEqual(retry.outcome, "completed")
        self.assertEqual(self.connector.counts[f"upsert:{self.quarantine}"], 2)

    def test_pending_recovery_is_mirrored_to_persistent_ledger(self):
        store = AuditStore(Path(self.directory.name) / "audit.db")
        try:
            connector = DelegatingFaultConnector(self.base)
            connector.inject(f"upsert:{self.quarantine}", RuntimeError("pending write"))
            connector.inject(f"get:{self.quarantine}", RuntimeError("pending readback"))
            executor = RecoveryExecutor(
                connector,
                active_collection=self.active,
                quarantine_collection=self.quarantine,
                audit_store=store,
            )
            result = executor.quarantine(
                self.point_id,
                reason=self.reason,
                evidence_hash=self.evidence_hash,
                migration_id="migration-persistent",
            )
            self.assertEqual(result.state, "copy_pending")
            record = store.get_qdrant_recovery_ledger("migration-persistent")
            self.assertIsNotNone(record)
            assert record is not None
            self.assertEqual(record["state"], "copy_pending")
        finally:
            store.close()

    def test_restart_reconciles_pending_delete_from_ledger(self):
        store = AuditStore(Path(self.directory.name) / "restart.db")
        try:
            connector = DelegatingFaultConnector(self.base)
            connector.inject(f"delete_if_matches:{self.active}", RuntimeError("pending delete"))
            first = RecoveryExecutor(
                connector,
                active_collection=self.active,
                quarantine_collection=self.quarantine,
                audit_store=store,
            )
            initial = first.quarantine(
                self.point_id,
                reason=self.reason,
                evidence_hash=self.evidence_hash,
                migration_id="migration-restart",
            )
            self.assertEqual(initial.state, "copy_verified_delete_pending")
            restarted = RecoveryExecutor(
                connector,
                active_collection=self.active,
                quarantine_collection=self.quarantine,
                audit_store=store,
            )
            results = restarted.reconcile_pending_recoveries()
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0].state, "quarantined")
            self.assertIsNone(self.base.get_point(self.active, self.point_id))
            ledger = store.get_qdrant_recovery_ledger("migration-restart")
            self.assertEqual(ledger["state"], "quarantined")
            self.assertEqual(ledger["attempts"], 1)
        finally:
            store.close()

    def test_restart_reconciliation_preserves_replacement_on_commitment_mismatch(self):
        store = AuditStore(Path(self.directory.name) / "replacement.db")
        try:
            connector = DelegatingFaultConnector(self.base)
            connector.inject(f"delete_if_matches:{self.active}", RuntimeError("pending delete"))
            first = RecoveryExecutor(connector, active_collection=self.active, quarantine_collection=self.quarantine, audit_store=store)
            initial = first.quarantine(self.point_id, reason=self.reason, evidence_hash=self.evidence_hash, migration_id="migration-replacement")
            self.assertEqual(initial.state, "copy_verified_delete_pending")
            replacement = StoredPoint(self.point_id, self.original.vector, recovery_payload(chunk_id="replacement", text="replacement"))
            self.base.upsert_point(self.active, replacement)
            restarted = RecoveryExecutor(connector, active_collection=self.active, quarantine_collection=self.quarantine, audit_store=store)
            result = restarted.reconcile_pending_recoveries()[0]
            self.assertEqual(result.error_code, "active_binding_mismatch")
            self.assertEqual(self.base.get_point(self.active, self.point_id), replacement)
            self.assertEqual(store.get_qdrant_recovery_ledger("migration-replacement")["state"], "copy_verified_delete_pending")
        finally:
            store.close()

    def test_quarantine_write_mismatched_replacement_is_preserved(self):
        replacement = StoredPoint(
            self.point_id,
            (0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            recovery_payload(chunk_id="replacement", text="replacement private"),
        )

        def replace_then_raise(collection, point):
            self.base.upsert_point(collection, replacement)
            raise RuntimeError("private replacement exception")

        self.connector.inject(f"upsert:{self.quarantine}", replace_then_raise)

        result = self.run_quarantine()

        self.assertEqual(result.state, "failed_closed")
        self.assertEqual(result.error_code, "quarantine_ownership_conflict")
        self.assertEqual(
            self.base.get_point(self.quarantine, self.point_id), replacement
        )
        self.assert_active_original()

    def test_readback_none_cleans_copy_and_preserves_active(self):
        self.connector.inject(f"get:{self.quarantine}", None)

        result = self.run_quarantine()

        self.assertEqual(result.state, "failed_closed")
        self.assertEqual(result.error_code, "quarantine_verify_failed")
        self.assert_active_original()
        self.assertIsNone(self.base.get_point(self.quarantine, self.point_id))
        self.assertNotIn(f"delete_if_matches:{self.active}", self.connector.calls)

    def test_readback_vector_or_payload_mismatch_cleans_copy(self):
        variants = (
            StoredPoint(
                self.point_id,
                (0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
                dict(self.original.payload),
            ),
            StoredPoint(
                self.point_id,
                self.original.vector,
                recovery_payload(chunk_id="different", text="private token text"),
            ),
            StoredPoint(
                stable_point_id(self.quarantine, "different", "identity"),
                self.original.vector,
                dict(self.original.payload),
            ),
        )
        for returned in variants:
            with self.subTest(returned_point=returned.point_id):
                self.base.delete_point(self.quarantine, self.point_id)
                self.connector.calls.clear()
                self.connector.inject(f"get:{self.quarantine}", returned)
                result = self.run_quarantine(
                    migration_id=f"migration-{len(self.executor._records) + 2}"
                )
                self.assertEqual(result.error_code, "quarantine_verify_failed")
                self.assert_active_original()
                self.assertIsNone(self.base.get_point(self.quarantine, self.point_id))

    def test_bad_copy_cleanup_does_not_delete_replacement(self):
        replacement = StoredPoint(
            self.point_id,
            (0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            recovery_payload(chunk_id="replacement", text="replacement private"),
        )

        def replace_during_verify(collection, point_id):
            self.base.upsert_point(collection, replacement)
            return replacement

        self.connector.inject(
            f"get:{self.quarantine}", replace_during_verify
        )

        result = self.run_quarantine()

        self.assertEqual(result.state, "failed_closed")
        self.assertEqual(result.error_code, "quarantine_cleanup_ambiguous")
        self.assertEqual(
            self.base.get_point(self.quarantine, self.point_id), replacement
        )
        self.assert_active_original()

    def test_bad_copy_cleanup_failure_is_ambiguous_and_preserves_active(self):
        self.connector.inject(f"get:{self.quarantine}", None)
        self.connector.inject(
            f"delete_if_matches:{self.quarantine}",
            RuntimeError("private cleanup exception"),
        )

        result = self.run_quarantine()

        self.assertEqual(result.state, "failed_closed")
        self.assertEqual(result.error_code, "quarantine_cleanup_ambiguous")
        self.assert_active_original()
        self.assertNotIn(f"delete_if_matches:{self.active}", self.connector.calls)

    def test_bad_copy_cleanup_absence_failure_is_ambiguous(self):
        self.connector.inject(f"get:{self.quarantine}", None)
        self.connector.inject(
            f"delete_if_matches:{self.quarantine}",
            RuntimeError("private cleanup delete exception"),
        )
        self.connector.inject(
            f"get:{self.quarantine}",
            RuntimeError("private cleanup lookup exception"),
        )

        result = self.run_quarantine()

        self.assertEqual(result.state, "failed_closed")
        self.assertEqual(result.error_code, "quarantine_cleanup_ambiguous")
        self.assert_active_original()
        self.assertNotIn(f"delete_if_matches:{self.active}", self.connector.calls)

    def test_bad_copy_cleanup_delete_then_raise_is_confirmed_by_absence(self):
        self.connector.inject(f"get:{self.quarantine}", None)

        def delete_then_raise(collection, point_id, vector_value, payload_value):
            self.base.delete_point_if_matches(
                collection,
                point_id,
                vector_hash_value=vector_value,
                payload_hash_value=payload_value,
            )
            raise RuntimeError("private cleanup post-delete exception")

        self.connector.inject(
            f"delete_if_matches:{self.quarantine}", delete_then_raise
        )

        result = self.run_quarantine()

        self.assertEqual(result.state, "failed_closed")
        self.assertEqual(result.error_code, "quarantine_verify_failed")
        self.assert_active_original()
        self.assertIsNone(self.base.get_point(self.quarantine, self.point_id))

    def test_delete_failure_keeps_verified_copy_and_retry_does_not_recopy(self):
        self.connector.inject(
            f"delete_if_matches:{self.active}", RuntimeError("private delete failure")
        )
        first = self.run_quarantine()

        self.assertEqual(first.state, "copy_verified_delete_pending")
        self.assertEqual(first.error_code, "active_delete_pending")
        self.assert_active_original()
        self.assertIsNotNone(self.base.get_point(self.quarantine, self.point_id))
        upserts = self.connector.counts[f"upsert:{self.quarantine}"]

        retry = self.run_quarantine()

        self.assertEqual(retry.state, "quarantined")
        self.assertEqual(retry.outcome, "completed")
        self.assertEqual(self.connector.counts[f"upsert:{self.quarantine}"], upserts)
        self.assertIsNone(self.base.get_point(self.active, self.point_id))

    def test_pending_quarantine_lookup_ambiguity_remains_retryable(self):
        self.connector.inject(
            f"delete_if_matches:{self.active}",
            RuntimeError("initial conditional delete failure"),
        )
        first = self.run_quarantine()
        self.assertEqual(first.state, "copy_verified_delete_pending")
        upserts = self.connector.counts[f"upsert:{self.quarantine}"]
        self.connector.inject(
            f"get:{self.quarantine}",
            RuntimeError("private transient quarantine lookup failure"),
        )

        ambiguous = self.run_quarantine()

        self.assertEqual(ambiguous.state, "copy_verified_delete_pending")
        self.assertEqual(ambiguous.outcome, "retry_pending")
        self.assertEqual(ambiguous.error_code, "quarantine_copy_ambiguous")
        self.assertEqual(
            self.executor._records[self.migration_id].state,
            "copy_verified_delete_pending",
        )
        self.assertEqual(self.connector.counts[f"upsert:{self.quarantine}"], upserts)
        self.assert_active_original()
        self.assertIsNotNone(self.base.get_point(self.quarantine, self.point_id))
        self.assertNotIn("private transient quarantine lookup failure", repr(ambiguous))

        completed = self.run_quarantine()

        self.assertEqual(completed.state, "quarantined")
        self.assertEqual(completed.outcome, "completed")
        self.assertEqual(self.connector.counts[f"upsert:{self.quarantine}"], upserts)

    def test_pending_retry_does_not_delete_replacement_active_point(self):
        self.connector.inject(
            f"delete_if_matches:{self.active}",
            RuntimeError("initial pending delete"),
        )
        first = self.run_quarantine()
        self.assertEqual(first.state, "copy_verified_delete_pending")
        self.base.delete_point(self.active, self.point_id)
        replacement_payload = recovery_payload(
            chunk_id="replacement", text="replacement private text"
        )
        replacement = StoredPoint(
            self.point_id,
            (0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            replacement_payload,
        )
        self.base.upsert_point(self.active, replacement)
        deletes_before = self.connector.counts[f"delete_if_matches:{self.active}"]

        retry = self.run_quarantine()

        self.assertEqual(retry.state, "failed_closed")
        self.assertEqual(retry.error_code, "active_binding_mismatch")
        self.assertEqual(
            self.connector.counts[f"delete_if_matches:{self.active}"],
            deletes_before + 1,
        )
        self.assertEqual(self.base.get_point(self.active, self.point_id), replacement)
        self.assertIsNotNone(self.base.get_point(self.quarantine, self.point_id))
        self.assertEqual(
            self.executor._records[self.migration_id].state,
            "copy_verified_delete_pending",
        )
        repeated = self.run_quarantine()
        self.assertEqual(repeated.error_code, "active_binding_mismatch")
        self.assertEqual(
            self.connector.counts[f"delete_if_matches:{self.active}"],
            deletes_before + 2,
        )

    def test_pending_revalidation_lookup_failure_is_safe_and_retryable(self):
        self.connector.inject(
            f"delete_if_matches:{self.active}",
            RuntimeError("initial pending delete"),
        )
        self.run_quarantine()
        deletes_before = self.connector.counts[f"delete_if_matches:{self.active}"]
        self.connector.inject(
            f"get:{self.active}", RuntimeError("private revalidation exception")
        )
        self.connector.inject(
            f"delete_if_matches:{self.active}",
            RuntimeError("private conditional delete exception"),
        )

        result = self.run_quarantine()

        self.assertEqual(result.state, "copy_verified_delete_pending")
        self.assertEqual(result.error_code, "active_absence_ambiguous")
        self.assertEqual(
            self.connector.counts[f"delete_if_matches:{self.active}"],
            deletes_before + 1,
        )
        self.assertEqual(
            self.executor._records[self.migration_id].state,
            "copy_verified_delete_pending",
        )
        self.assertNotIn("private revalidation exception", repr(result))

    def test_pending_conditional_delete_missing_converges_without_delete(self):
        self.connector.inject(
            f"delete_if_matches:{self.active}",
            RuntimeError("initial pending delete"),
        )
        self.run_quarantine()
        self.base.delete_point(self.active, self.point_id)
        deletes_before = self.connector.counts[f"delete_if_matches:{self.active}"]

        result = self.run_quarantine()

        self.assertEqual(result.state, "quarantined")
        self.assertEqual(result.outcome, "completed")
        self.assertIsNone(result.error_code)
        self.assertEqual(
            self.connector.counts[f"delete_if_matches:{self.active}"],
            deletes_before + 1,
        )
        self.assertIsNotNone(self.base.get_point(self.quarantine, self.point_id))

    def test_initial_copy_does_not_delete_replacement_active_point(self):
        replacement_payload = recovery_payload(
            chunk_id="replacement", text="replacement private text"
        )
        replacement = StoredPoint(
            self.point_id,
            (0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            replacement_payload,
        )

        def copy_then_replace(collection, point):
            self.base.upsert_point(collection, point)
            self.base.delete_point(self.active, self.point_id)
            self.base.upsert_point(self.active, replacement)

        self.connector.inject(f"upsert:{self.quarantine}", copy_then_replace)

        result = self.run_quarantine()

        self.assertEqual(result.state, "failed_closed")
        self.assertEqual(result.error_code, "active_binding_mismatch")
        self.assertEqual(
            self.connector.calls.count(f"delete_if_matches:{self.active}"), 1
        )
        self.assertEqual(self.base.get_point(self.active, self.point_id), replacement)
        self.assertIsNotNone(self.base.get_point(self.quarantine, self.point_id))

    def test_delete_that_succeeds_then_raises_completes_after_absence_check(self):
        def delete_then_raise(collection, point_id, vector_value, payload_value):
            self.base.delete_point_if_matches(
                collection,
                point_id,
                vector_hash_value=vector_value,
                payload_hash_value=payload_value,
            )
            raise RuntimeError("raw post-delete exception")

        self.connector.inject(f"delete_if_matches:{self.active}", delete_then_raise)

        result = self.run_quarantine()

        self.assertEqual(result.state, "quarantined")
        self.assertEqual(result.outcome, "completed")
        self.assertIsNone(result.error_code)

    def test_delete_returning_while_active_remains_is_pending(self):
        self.connector.inject(f"delete_if_matches:{self.active}", "not_deleted")

        result = self.run_quarantine()

        self.assertEqual(result.state, "copy_verified_delete_pending")
        self.assertEqual(result.error_code, "active_delete_pending")
        self.assert_active_original()

    def test_post_delete_lookup_failure_is_ambiguous_and_keeps_copy(self):
        def delete_then_raise(collection, point_id, vector_value, payload_value):
            self.base.delete_point_if_matches(
                collection,
                point_id,
                vector_hash_value=vector_value,
                payload_hash_value=payload_value,
            )
            raise RuntimeError("private delete exception")

        self.connector.inject(
            f"delete_if_matches:{self.active}", delete_then_raise
        )
        self.connector.inject(
            f"get:{self.active}",
            self.original,
            RuntimeError("private absence lookup failure"),
        )

        result = self.run_quarantine()

        self.assertEqual(result.state, "copy_verified_delete_pending")
        self.assertEqual(result.error_code, "active_absence_ambiguous")
        self.assertIsNotNone(self.base.get_point(self.quarantine, self.point_id))
        self.assertIsNone(self.base.get_point(self.active, self.point_id))
        retry = self.run_quarantine()
        self.assertEqual(retry.state, "quarantined")

    def test_invalid_retry_bindings_do_not_mutate_existing_record_or_other_point(self):
        self.connector.inject(
            f"delete_if_matches:{self.active}", RuntimeError("pending")
        )
        first = self.run_quarantine()
        self.assertEqual(first.state, "copy_verified_delete_pending")
        before = self.executor._records[self.migration_id]
        other_id = stable_point_id(self.active, "doc-manual", "other")
        other = StoredPoint(other_id, self.original.vector, dict(self.original.payload))
        self.base.upsert_point(self.active, other)

        attempts = (
            {"migration_id": "migration-wrong"},
            {"point_id": other_id},
            {"point_id": stable_point_id(self.active, "missing", "missing")},
            {"reason": "chunk_injection"},
            {"evidence_hash": "b" * 64},
        )
        for values in attempts:
            with self.subTest(values=values):
                result = self.run_quarantine(**values)
                self.assertEqual(result.state, "failed_closed")
        self.assertEqual(self.executor._records[self.migration_id], before)
        self.assertEqual(self.base.get_point(self.active, other_id), other)

    def test_record_tamper_fails_closed_without_connector_mutation(self):
        self.connector.inject(
            f"delete_if_matches:{self.active}", RuntimeError("pending")
        )
        self.run_quarantine()
        record = self.executor._records[self.migration_id]
        baseline_calls = list(self.connector.calls)

        for field, value in (
            ("active_collection", "other-active"),
            ("migration_id", "migration-tampered"),
            ("original_vector_hash", "b" * 64),
            ("expected_quarantine_payload_hash", "c" * 64),
            ("state", "quarantined"),
        ):
            with self.subTest(field=field):
                self.executor._records[self.migration_id] = replace(
                    record, **{field: value}
                )
                result = self.run_quarantine()
                self.assertEqual(result.state, "failed_closed")
                self.assertEqual(result.error_code, "record_integrity_failed")
                self.assertEqual(self.connector.calls, baseline_calls)
        self.executor._records[self.migration_id] = record

    def test_completed_repeat_is_already_completed_without_connector_calls(self):
        first = self.run_quarantine()
        call_count = len(self.connector.calls)

        repeated = self.run_quarantine()

        self.assertEqual(first.state, "quarantined")
        self.assertEqual(repeated.state, "quarantined")
        self.assertEqual(repeated.outcome, "already_completed")
        self.assertEqual(len(self.connector.calls), call_count)

    def test_result_to_dict_is_json_safe_fresh_and_redacted(self):
        result = self.run_quarantine()

        first = result.to_dict()
        encoded = json.dumps(first, sort_keys=True, allow_nan=False)
        first["audit"][0]["stage"] = "mutated"
        second = result.to_dict()

        self.assertEqual(second["audit"][0]["stage"], "active_lookup")
        for raw in (
            self.active,
            self.quarantine,
            self.point_id,
            self.migration_id,
            "private token text",
        ):
            self.assertNotIn(raw, encoded)

    def test_same_migration_concurrency_is_serialized_without_double_mutation(self):
        entered = Event()
        release = Event()

        def blocking_upsert(collection, point):
            self.base.upsert_point(collection, point)
            entered.set()
            release.wait(5)

        self.connector.inject(f"upsert:{self.quarantine}", blocking_upsert)
        results: list[RecoveryResult] = []
        results_lock = Lock()

        def run():
            value = self.run_quarantine()
            with results_lock:
                results.append(value)

        first = Thread(target=run)
        second = Thread(target=run)
        first.start()
        self.assertTrue(entered.wait(2))
        second.start()
        self.assertTrue(second.is_alive())
        release.set()
        first.join(5)
        second.join(5)

        self.assertEqual(
            sorted(result.outcome for result in results),
            ["already_completed", "completed"],
        )
        self.assertEqual(self.connector.counts[f"upsert:{self.quarantine}"], 1)
        self.assertEqual(
            self.connector.counts[f"delete_if_matches:{self.active}"], 1
        )

    def test_reserved_payload_and_invalid_exact_inputs_fail_without_mutation(self):
        class StringSubclass(str):
            pass

        reserved_id = stable_point_id(self.active, "doc-manual", "reserved")
        reserved_payload = dict(self.original.payload)
        reserved_payload["migration_id"] = "attacker-value"
        reserved = StoredPoint(reserved_id, self.original.vector, reserved_payload)
        self.base.upsert_point(self.active, reserved)
        cases = (
            {"point_id": reserved_id, "migration_id": "migration-reserved"},
            {"reason": "unknown_reason"},
            {"reason": StringSubclass(self.reason)},
            {"evidence_hash": "A" * 64},
            {"migration_id": "unsafe migration id"},
            {"point_id": self.point_id.upper()},
        )
        for values in cases:
            with self.subTest(values=values):
                result = self.run_quarantine(**values)
                self.assertEqual(result.state, "failed_closed")
        self.assertEqual(self.base.get_point(self.active, reserved_id), reserved)


class ReviewDispositionTests(unittest.TestCase):
    active = "review_active_723"
    quarantine = "review_quarantine_723"
    migration_id = "review-migration-1"
    reason = "rag_poisoning"
    evidence_hash = "d" * 64

    def setUp(self):
        self.directory = TemporaryDirectory()
        self.base = QdrantLocalConnector(
            self.directory.name, vector_size=8, distance="cosine"
        )
        for collection in (self.active, self.quarantine):
            self.base.ensure_collection(collection, vector_size=8, distance="cosine")
        self.point_id = stable_point_id(self.active, "review-doc", "review-chunk")
        self.original = StoredPoint(
            self.point_id,
            (1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            {
                **recovery_payload(chunk_id="review-chunk", text="raw private token"),
                "nested": {"items": [1, {"kept": True}]},
            },
        )
        self.base.upsert_point(self.active, self.original)
        self.connector = DelegatingFaultConnector(self.base)
        self.executor = RecoveryExecutor(
            self.connector,
            active_collection=self.active,
            quarantine_collection=self.quarantine,
        )

    def tearDown(self):
        self.base.close()
        self.directory.cleanup()

    def quarantine_point(self):
        result = self.executor.quarantine(
            self.point_id,
            reason=self.reason,
            evidence_hash=self.evidence_hash,
            migration_id=self.migration_id,
        )
        self.assertEqual(result.state, "quarantined")
        return result

    def review(self, action="approve_restore", **values):
        return self.executor.review(
            values.get("point_id", self.point_id),
            migration_id=values.get("migration_id", self.migration_id),
            action=action,
        )

    def assert_safe(self, result):
        encoded = json.dumps(result.to_dict(), sort_keys=True, allow_nan=False)
        for raw in (
            self.active,
            self.quarantine,
            self.point_id,
            self.migration_id,
            "raw private token",
            "/private/customer/path",
        ):
            self.assertNotIn(raw, encoded)

    def test_approve_restore_reconstructs_exact_original_and_removes_copy(self):
        self.quarantine_point()
        quarantined = self.base.get_point(self.quarantine, self.point_id)
        self.assertIsNotNone(quarantined)

        result = self.review()

        self.assertEqual((result.state, result.outcome, result.error_code), (
            "restored", "completed", None
        ))
        self.assertEqual(self.base.get_point(self.active, self.point_id), self.original)
        self.assertIsNone(self.base.get_point(self.quarantine, self.point_id))
        self.assertEqual(
            [entry["stage"] for entry in result.audit],
            [
                "review_quarantine_verify",
                "active_restore",
                "active_restore_verify",
                "review_quarantine_delete",
            ],
        )
        self.assert_safe(result)

    def test_conditional_restore_write_has_fixed_non_overwriting_outcomes(self):
        candidate_id = stable_point_id(self.active, "conditional", "restore")
        candidate = StoredPoint(
            candidate_id,
            self.original.vector,
            recovery_payload(chunk_id="conditional", text="conditional private"),
        )
        expected_vector = vector_hash(candidate.vector)
        expected_payload = payload_hash(candidate.payload)

        inserted = self.base.upsert_point_if_absent(
            self.active,
            candidate,
            expected_vector_hash=expected_vector,
            expected_payload_hash=expected_payload,
        )
        already = self.base.upsert_point_if_absent(
            self.active,
            candidate,
            expected_vector_hash=expected_vector,
            expected_payload_hash=expected_payload,
        )
        replacement = StoredPoint(
            candidate_id,
            (0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            recovery_payload(chunk_id="replacement", text="replacement private"),
        )
        self.base.upsert_point(self.active, replacement)
        conflict = self.base.upsert_point_if_absent(
            self.active,
            candidate,
            expected_vector_hash=expected_vector,
            expected_payload_hash=expected_payload,
        )

        self.assertEqual((inserted, already, conflict), (
            "inserted", "already_exact", "conflict"
        ))
        self.assertEqual(self.base.get_point(self.active, candidate_id), replacement)

    def test_conditional_restore_write_disambiguates_backend_failures(self):
        candidate_id = stable_point_id(self.active, "conditional", "failure")
        candidate = StoredPoint(
            candidate_id,
            self.original.vector,
            recovery_payload(chunk_id="failure", text="failure private"),
        )
        expected_vector = vector_hash(candidate.vector)
        expected_payload = payload_hash(candidate.payload)
        raw_upsert = self.base._client.upsert

        self.base._client.upsert = lambda *args, **kwargs: (_ for _ in ()).throw(
            RuntimeError("private pre-write")
        )
        failed = self.base.upsert_point_if_absent(
            self.active,
            candidate,
            expected_vector_hash=expected_vector,
            expected_payload_hash=expected_payload,
        )

        def write_then_raise(*args, **kwargs):
            raw_upsert(*args, **kwargs)
            raise RuntimeError("private post-write")

        self.base._client.upsert = write_then_raise
        committed = self.base.upsert_point_if_absent(
            self.active,
            candidate,
            expected_vector_hash=expected_vector,
            expected_payload_hash=expected_payload,
        )
        self.assertEqual((failed, committed), ("write_failed", "already_exact"))

        ambiguous_id = stable_point_id(self.active, "conditional", "ambiguous")
        ambiguous_point = StoredPoint(
            ambiguous_id,
            self.original.vector,
            recovery_payload(chunk_id="ambiguous", text="ambiguous private"),
        )
        raw_retrieve = self.base._client.retrieve
        retrieve_calls = 0

        def ambiguous_readback(*args, **kwargs):
            nonlocal retrieve_calls
            retrieve_calls += 1
            if retrieve_calls == 2:
                raise RuntimeError("private readback")
            return raw_retrieve(*args, **kwargs)

        self.base._client.upsert = raw_upsert
        self.base._client.retrieve = ambiguous_readback
        ambiguous = self.base.upsert_point_if_absent(
            self.active,
            ambiguous_point,
            expected_vector_hash=vector_hash(ambiguous_point.vector),
            expected_payload_hash=payload_hash(ambiguous_point.payload),
        )
        self.base._client.retrieve = raw_retrieve

        self.assertEqual(ambiguous, "ambiguous")
        self.assertEqual(
            self.base.get_point(self.active, ambiguous_id), ambiguous_point
        )

    def test_confirm_delete_revalidates_binding_and_completes(self):
        self.quarantine_point()

        result = self.review("confirm_delete")

        self.assertEqual((result.state, result.outcome, result.error_code), (
            "deleted", "completed", None
        ))
        self.assertIsNone(self.base.get_point(self.active, self.point_id))
        self.assertIsNone(self.base.get_point(self.quarantine, self.point_id))
        self.assertEqual(
            [entry["stage"] for entry in result.audit],
            ["review_quarantine_verify", "review_quarantine_delete"],
        )

    def test_completed_repeat_is_idempotent_and_conflicting_action_is_rejected(self):
        self.quarantine_point()
        first = self.review()
        counts = dict(self.connector.counts)

        repeated = self.review()
        conflict = self.review("confirm_delete")

        self.assertEqual(first.state, "restored")
        self.assertEqual(repeated.outcome, "already_completed")
        self.assertEqual(conflict.error_code, "disposition_conflict")
        self.assertEqual(self.connector.counts, counts)
        self.assertEqual(self.base.get_point(self.active, self.point_id), self.original)
        self.assertIsNone(self.base.get_point(self.quarantine, self.point_id))
        self.assertEqual(self.executor._records[self.migration_id].state, "restored")

    def test_invalid_unknown_mismatch_and_pending_requests_do_not_mutate(self):
        unknown = self.review()
        invalid = self.review("restore-now")
        self.connector.inject(
            f"delete_if_matches:{self.active}", RuntimeError("pending private")
        )
        pending = self.executor.quarantine(
            self.point_id,
            reason=self.reason,
            evidence_hash=self.evidence_hash,
            migration_id=self.migration_id,
        )
        before = self.executor._records[self.migration_id]
        not_ready = self.review()
        mismatch = self.review(migration_id="different-migration")

        self.assertEqual(unknown.error_code, "review_not_found")
        self.assertEqual(invalid.error_code, "invalid_request")
        self.assertEqual(pending.state, "copy_verified_delete_pending")
        self.assertEqual((not_ready.outcome, not_ready.error_code), (
            "not_ready", "review_not_ready"
        ))
        self.assertEqual(mismatch.error_code, "migration_binding_mismatch")
        self.assertEqual(self.executor._records[self.migration_id], before)
        self.assertEqual(self.base.get_point(self.active, self.point_id), self.original)
        self.assertIsNotNone(self.base.get_point(self.quarantine, self.point_id))

    def test_missing_or_tampered_quarantine_fails_closed_without_other_mutation(self):
        self.quarantine_point()
        before = self.executor._records[self.migration_id]
        other_id = stable_point_id(self.active, "review-doc", "other")
        other = StoredPoint(
            other_id,
            self.original.vector,
            recovery_payload(chunk_id="other", text="other private token"),
        )
        self.base.upsert_point(self.active, other)
        quarantined = self.base.get_point(self.quarantine, self.point_id)
        assert quarantined is not None
        tampered_payload = {
            **recovery_payload(chunk_id="review-chunk", text="raw private token"),
            "nested": {"items": [1, {"kept": True}]},
        }
        for field in (
            "original_collection",
            "original_point_id",
            "quarantine_reason",
            "quarantine_evidence_hash",
            "disposition",
            "migration_id",
        ):
            tampered_payload[field] = quarantined.payload[field]
        self.base.upsert_point(
            self.quarantine,
            StoredPoint(
                self.point_id,
                (0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
                tampered_payload,
            ),
        )

        result = self.review()

        self.assertEqual(result.error_code, "review_quarantine_mismatch")
        self.assertIsNone(self.base.get_point(self.active, self.point_id))
        self.assertEqual(self.base.get_point(self.active, other_id), other)
        self.assertIsNotNone(self.base.get_point(self.quarantine, self.point_id))
        self.assertEqual(self.executor._records[self.migration_id], before)

    def test_restore_never_overwrites_active_replacement(self):
        self.quarantine_point()
        replacement = StoredPoint(
            self.point_id,
            (0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            recovery_payload(chunk_id="replacement", text="replacement secret"),
        )
        self.base.upsert_point(self.active, replacement)

        result = self.review()

        self.assertEqual(result.error_code, "active_conflict")
        self.assertEqual(self.base.get_point(self.active, self.point_id), replacement)
        self.assertIsNotNone(self.base.get_point(self.quarantine, self.point_id))

    def test_restore_write_failures_are_retryable_and_write_then_raise_converges(self):
        self.quarantine_point()
        self.connector.inject(
            f"upsert_if_absent:{self.active}", RuntimeError("private pre-write")
        )
        first = self.review()
        self.assertEqual((first.state, first.outcome, first.error_code), (
            "quarantined", "retry_pending", "active_restore_write_failed"
        ))
        self.assertIsNone(self.base.get_point(self.active, self.point_id))
        self.assertIsNotNone(self.base.get_point(self.quarantine, self.point_id))

        def write_then_raise(collection, point, vector_value, payload_value):
            self.base.upsert_point_if_absent(
                collection,
                point,
                expected_vector_hash=vector_value,
                expected_payload_hash=payload_value,
            )
            raise RuntimeError("private post-write")

        self.connector.inject(f"upsert_if_absent:{self.active}", write_then_raise)
        completed = self.review()
        self.assertEqual(completed.state, "restored")
        self.assertEqual(self.base.get_point(self.active, self.point_id), self.original)

    def test_restore_partial_delete_failure_retries_without_upsert(self):
        self.quarantine_point()
        self.connector.inject(
            f"delete_if_matches:{self.quarantine}",
            RuntimeError("private delete failure"),
        )
        first = self.review()
        upserts = self.connector.counts[f"upsert_if_absent:{self.active}"]

        retry = self.review()

        self.assertEqual(first.error_code, "review_delete_pending")
        self.assertEqual(retry.state, "restored")
        self.assertEqual(
            self.connector.counts[f"upsert_if_absent:{self.active}"], upserts
        )
        self.assertEqual(self.base.get_point(self.active, self.point_id), self.original)

    def test_restore_verification_mismatch_preserves_wrong_inserted_binding(self):
        self.quarantine_point()
        wrong = StoredPoint(
            self.point_id,
            (0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            recovery_payload(chunk_id="wrong", text="wrong private token"),
        )

        def insert_wrong(collection, point, vector_value, payload_value):
            self.base.upsert_point(collection, wrong)
            return "inserted"

        self.connector.inject(f"upsert_if_absent:{self.active}", insert_wrong)

        result = self.review()

        self.assertEqual(result.error_code, "active_restore_verify_failed")
        self.assertEqual(self.base.get_point(self.active, self.point_id), wrong)
        self.assertIsNotNone(self.base.get_point(self.quarantine, self.point_id))

    def test_restore_verification_cleanup_preserves_replacement(self):
        self.quarantine_point()
        replacement = StoredPoint(
            self.point_id,
            (0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            recovery_payload(chunk_id="replacement", text="replacement private"),
        )

        def insert_original(collection, point, vector_value, payload_value):
            return self.base.upsert_point_if_absent(
                collection,
                point,
                expected_vector_hash=vector_value,
                expected_payload_hash=payload_value,
            )

        def replace_during_verify(collection, point_id):
            self.base.delete_point(collection, point_id)
            self.base.upsert_point(collection, replacement)
            return replacement

        self.connector.inject(f"get:{self.active}", None, replace_during_verify)
        self.connector.inject(f"upsert_if_absent:{self.active}", insert_original)

        result = self.review()

        self.assertEqual(result.error_code, "active_restore_verify_failed")
        self.assertEqual(self.base.get_point(self.active, self.point_id), replacement)
        self.assertIsNotNone(self.base.get_point(self.quarantine, self.point_id))

    def test_restore_verify_ambiguity_preserves_preexisting_exact_active(self):
        self.quarantine_point()
        self.base.upsert_point(self.active, self.original)
        self.connector.inject(
            f"get:{self.active}", None, RuntimeError("private verify lookup")
        )

        first = self.review()

        self.assertEqual(
            (first.state, first.outcome, first.error_code),
            (
                "quarantined",
                "retry_pending",
                "active_restore_verify_ambiguous",
            ),
        )
        self.assertNotIn("private verify lookup", json.dumps(first.to_dict()))
        self.assertEqual(self.base.get_point(self.active, self.point_id), self.original)
        self.assertIsNotNone(self.base.get_point(self.quarantine, self.point_id))
        self.assertEqual(
            self.connector.counts[f"upsert_if_absent:{self.active}"], 1
        )

        completed = self.review()

        self.assertEqual(completed.state, "restored")
        self.assertEqual(self.base.get_point(self.active, self.point_id), self.original)
        self.assertIsNone(self.base.get_point(self.quarantine, self.point_id))
        self.assertEqual(
            self.connector.counts[f"upsert_if_absent:{self.active}"], 1
        )

    def test_restore_verify_mismatch_classifies_preexisting_active_conflict(self):
        self.quarantine_point()
        self.base.upsert_point(self.active, self.original)
        replacement = StoredPoint(
            self.point_id,
            (0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            recovery_payload(chunk_id="replacement", text="replacement private"),
        )

        def replace_during_verify(collection, point_id):
            self.base.delete_point(collection, point_id)
            self.base.upsert_point(collection, replacement)
            return replacement

        self.connector.inject(
            f"get:{self.active}", self.original, replace_during_verify
        )

        conflict = self.review()

        self.assertEqual(
            (conflict.state, conflict.outcome, conflict.error_code),
            ("quarantined", "failed_closed", "active_conflict"),
        )
        self.assertEqual(self.base.get_point(self.active, self.point_id), replacement)
        self.assertIsNotNone(self.base.get_point(self.quarantine, self.point_id))
        record = self.executor._records[self.migration_id]
        self.assertEqual(record.state, "quarantined")
        self.assertEqual(record.requested_action, "approve_restore")
        self.assertIsNone(record.completed_action)

        self.base.delete_point(self.active, self.point_id)
        self.base.upsert_point(self.active, self.original)
        completed = self.review()

        self.assertEqual(completed.state, "restored")
        self.assertEqual(self.base.get_point(self.active, self.point_id), self.original)
        self.assertIsNone(self.base.get_point(self.quarantine, self.point_id))

    def test_restore_verify_missing_is_deterministic_and_retryable(self):
        self.quarantine_point()
        self.base.upsert_point(self.active, self.original)

        def remove_during_verify(collection, point_id):
            self.base.delete_point(collection, point_id)
            return None

        self.connector.inject(
            f"get:{self.active}", self.original, remove_during_verify
        )
        deletes = self.connector.counts.get(f"delete_if_matches:{self.active}", 0)

        missing = self.review()

        self.assertEqual(
            (missing.state, missing.outcome, missing.error_code),
            ("quarantined", "failed_closed", "active_restore_verify_failed"),
        )
        self.assertIsNone(self.base.get_point(self.active, self.point_id))
        self.assertIsNotNone(self.base.get_point(self.quarantine, self.point_id))
        self.assertEqual(
            self.connector.counts.get(f"delete_if_matches:{self.active}", 0), deletes
        )

        completed = self.review()

        self.assertEqual(completed.state, "restored")
        self.assertEqual(self.base.get_point(self.active, self.point_id), self.original)
        self.assertIsNone(self.base.get_point(self.quarantine, self.point_id))

    def test_restore_write_readback_ambiguity_retries_to_completion(self):
        self.quarantine_point()
        self.connector.inject(f"get:{self.active}", None, RuntimeError("private read"))
        self.connector.inject(
            f"upsert_if_absent:{self.active}", RuntimeError("private write")
        )

        first = self.review()
        retry = self.review()

        self.assertEqual(first.error_code, "active_restore_ambiguous")
        self.assertEqual(retry.state, "restored")
        self.assertEqual(self.base.get_point(self.active, self.point_id), self.original)

    def test_restore_delete_then_raise_absence_ambiguity_retries_without_upsert(self):
        self.quarantine_point()

        def delete_then_raise(collection, point_id, vector_value, payload_value):
            self.base.delete_point_if_matches(
                collection,
                point_id,
                vector_hash_value=vector_value,
                payload_hash_value=payload_value,
            )
            raise RuntimeError("private post-delete")

        quarantined = self.base.get_point(self.quarantine, self.point_id)
        assert quarantined is not None
        self.connector.inject(
            f"delete_if_matches:{self.quarantine}", delete_then_raise
        )
        self.connector.inject(
            f"get:{self.quarantine}", quarantined, RuntimeError("private absence")
        )
        first = self.review()
        upserts = self.connector.counts[f"upsert_if_absent:{self.active}"]
        retry = self.review()

        self.assertEqual(first.error_code, "review_delete_ambiguous")
        self.assertEqual(retry.state, "restored")
        self.assertEqual(
            self.connector.counts[f"upsert_if_absent:{self.active}"], upserts
        )

    def test_confirm_delete_retry_preserves_replacement_quarantine(self):
        self.quarantine_point()
        self.connector.inject(
            f"delete_if_matches:{self.quarantine}", RuntimeError("private pre-delete")
        )
        first = self.review("confirm_delete")
        self.assertEqual(first.error_code, "review_delete_pending")
        replacement = StoredPoint(
            self.point_id,
            (0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            recovery_payload(chunk_id="replacement", text="replacement private"),
        )
        self.base.upsert_point(self.quarantine, replacement)

        retry = self.review("confirm_delete")

        self.assertEqual(retry.error_code, "review_quarantine_mismatch")
        self.assertEqual(
            self.base.get_point(self.quarantine, self.point_id), replacement
        )

    def test_confirm_delete_delete_then_raise_and_ambiguous_lookup_retry(self):
        self.quarantine_point()

        def delete_then_raise(collection, point_id, vector_value, payload_value):
            self.base.delete_point_if_matches(
                collection,
                point_id,
                vector_hash_value=vector_value,
                payload_hash_value=payload_value,
            )
            raise RuntimeError("private post-delete")

        self.connector.inject(
            f"delete_if_matches:{self.quarantine}", delete_then_raise
        )
        quarantined = self.base.get_point(self.quarantine, self.point_id)
        assert quarantined is not None
        self.connector.inject(
            f"get:{self.quarantine}",
            quarantined,
            RuntimeError("private ambiguous absence"),
        )
        first = self.review("confirm_delete")
        retry = self.review("confirm_delete")

        self.assertEqual(first.error_code, "review_delete_ambiguous")
        self.assertEqual(retry.state, "deleted")
        self.assertIsNone(self.base.get_point(self.quarantine, self.point_id))

    def test_same_review_concurrency_has_one_effect(self):
        self.quarantine_point()
        entered = Event()
        release = Event()

        def blocking_write(collection, point, vector_value, payload_value):
            outcome = self.base.upsert_point_if_absent(
                collection,
                point,
                expected_vector_hash=vector_value,
                expected_payload_hash=payload_value,
            )
            entered.set()
            release.wait(5)
            return outcome

        self.connector.inject(f"upsert_if_absent:{self.active}", blocking_write)
        results = []
        threads = [Thread(target=lambda: results.append(self.review())) for _ in range(2)]
        threads[0].start()
        self.assertTrue(entered.wait(2))
        threads[1].start()
        self.assertTrue(threads[1].is_alive())
        release.set()
        for thread in threads:
            thread.join(5)

        self.assertEqual(
            sorted(result.outcome for result in results),
            ["already_completed", "completed"],
        )
        self.assertEqual(self.connector.counts[f"upsert_if_absent:{self.active}"], 1)
        self.assertEqual(
            self.connector.counts[f"delete_if_matches:{self.quarantine}"], 1
        )


if __name__ == "__main__":
    unittest.main()
