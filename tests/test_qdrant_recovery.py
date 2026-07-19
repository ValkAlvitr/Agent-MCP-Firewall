from __future__ import annotations

import json
import math
import unittest
import warnings
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread

from qdrant_client import QdrantClient, models

from traceguard.qdrant_recovery import (
    QdrantLocalConnector,
    QdrantRecoveryError,
    load_qdrant_recovery_config,
    normalize_qdrant_recovery_config,
    qdrant_recovery_config_provenance,
)
from traceguard.rag_connector import RAGChunk, StoredPoint, stable_point_id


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


if __name__ == "__main__":
    unittest.main()
