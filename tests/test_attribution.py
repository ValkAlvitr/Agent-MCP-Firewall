import hashlib
import unittest

from traceguard.attribution import (
    TOKENIZER_IDENTITY,
    range_for_origin,
    redact_evidence,
    serialize_evidence_span,
    serialize_normalization_map,
    serialize_source_artifact,
    sha256_text,
    source_artifact,
    span_in_bounds,
)
from traceguard.models import (
    ContextSource,
    Detection,
    EvidenceSpan,
    NormalizationMap,
    Risk,
    SourceRange,
    Taint,
)


class AttributionContractTests(unittest.TestCase):
    def test_source_artifact_records_utf8_lengths_hash_and_redaction_mode(self):
        source = ContextSource("document", "doc-1", "A中", "untrusted", {"tag": "x"})

        artifact = source_artifact(source)

        self.assertEqual(artifact.source_id, "doc-1")
        self.assertEqual(artifact.utf8_byte_length, 4)
        self.assertEqual(artifact.character_length, 2)
        self.assertEqual(artifact.content_sha256, hashlib.sha256("A中".encode("utf-8")).hexdigest())
        self.assertEqual(artifact.storage_mode, "redacted")
        self.assertEqual(redact_evidence(source.content, artifact.storage_mode), "[REDACTED]")
        self.assertEqual(redact_evidence(source.content, "synthetic_full"), "A中")
        self.assertEqual(redact_evidence(source.content, "hash_only"), "")
        with self.assertRaises(ValueError):
            ContextSource("document", "doc-2", "content", storage_mode="unknown")

    def test_serializers_are_stable_and_convert_tuples_to_lists(self):
        origin = SourceRange(0, 2, 0, 2, 0, 4)
        normalization = NormalizationMap(
            normalized_text="ab",
            ranges=(origin,),
            transforms=("casefold",),
        )
        span = EvidenceSpan(
            source_id="doc-1",
            raw_byte_start=0,
            raw_byte_end=4,
            raw_char_start=0,
            raw_char_end=2,
            normalized_char_start=0,
            normalized_char_end=2,
            token_start=0,
            token_end=1,
            tokenizer=TOKENIZER_IDENTITY,
            evidence_sha256=sha256_text("A中"),
            match_type="policy",
            confidence=0.9,
            transforms=("casefold",),
        )

        self.assertEqual(
            serialize_source_artifact(source_artifact(ContextSource("document", "doc-1", "A中"))),
            serialize_source_artifact(source_artifact(ContextSource("document", "doc-1", "A中"))),
        )
        self.assertEqual(serialize_evidence_span(span)["schema_version"], "evidence_span.v1")
        self.assertEqual(serialize_evidence_span(span)["transforms"], ["casefold"])
        serialized_map = serialize_normalization_map(normalization)
        self.assertEqual(serialized_map["schema_version"], "normalization_map.v1")
        self.assertEqual(serialized_map["ranges"], [
            {
                "normalized_char_start": 0,
                "normalized_char_end": 2,
                "raw_char_start": 0,
                "raw_char_end": 2,
                "raw_byte_start": 0,
                "raw_byte_end": 4,
            }
        ])
        self.assertEqual(serialized_map["transforms"], ["casefold"])

    def test_optional_span_serializes_as_null(self):
        self.assertIsNone(serialize_evidence_span(None))

    def test_bounds_and_range_union_require_an_available_valid_span(self):
        artifact = source_artifact(ContextSource("document", "doc-1", "A中"))
        first = SourceRange(0, 1, 0, 1, 0, 1)
        second = SourceRange(1, 2, 1, 2, 1, 4)
        span = range_for_origin(
            "doc-1",
            (first, second),
            evidence_sha256=artifact.content_sha256,
            match_type="detector",
            confidence=1.0,
            token_start=0,
            token_end=2,
        )

        self.assertTrue(span_in_bounds(span, artifact))
        self.assertEqual((span.raw_byte_start, span.raw_byte_end), (0, 4))
        self.assertEqual((span.raw_char_start, span.raw_char_end), (0, 2))
        self.assertEqual((span.normalized_char_start, span.normalized_char_end), (0, 2))
        self.assertEqual(span.tokenizer, TOKENIZER_IDENTITY)
        unavailable = range_for_origin(
            "doc-1", (), evidence_sha256=artifact.content_sha256, match_type="detector", confidence=1.0
        )
        self.assertEqual(unavailable.span_status, "unavailable")
        self.assertIsNone(unavailable.raw_byte_start)
        self.assertFalse(span_in_bounds(unavailable, artifact))
        out_of_bounds = EvidenceSpan(
            source_id="doc-1",
            raw_byte_start=0,
            raw_byte_end=5,
            raw_char_start=0,
            raw_char_end=2,
            normalized_char_start=0,
            normalized_char_end=2,
            token_start=0,
            token_end=2,
            tokenizer=TOKENIZER_IDENTITY,
            evidence_sha256=artifact.content_sha256,
            match_type="detector",
            confidence=1.0,
        )
        self.assertFalse(span_in_bounds(out_of_bounds, artifact))

    def test_bounds_allow_normalization_expansion_beyond_raw_character_length(self):
        artifact = source_artifact(ContextSource("document", "doc-1", "ß"))
        expanded_span = EvidenceSpan(
            source_id="doc-1",
            raw_byte_start=0,
            raw_byte_end=2,
            raw_char_start=0,
            raw_char_end=1,
            normalized_char_start=0,
            normalized_char_end=2,
            token_start=0,
            token_end=1,
            tokenizer=TOKENIZER_IDENTITY,
            evidence_sha256=artifact.content_sha256,
            match_type="detector",
            confidence=1.0,
        )

        self.assertTrue(span_in_bounds(expanded_span, artifact))

    def test_range_for_origin_returns_unavailable_when_any_coordinate_is_missing(self):
        artifact = source_artifact(ContextSource("document", "doc-1", "A中"))
        incomplete_range = SourceRange(0, 2, 0, 2, None, None)

        span = range_for_origin(
            "doc-1",
            (incomplete_range,),
            evidence_sha256=artifact.content_sha256,
            match_type="detector",
            confidence=1.0,
        )

        self.assertEqual(span.span_status, "unavailable")
        self.assertEqual(
            (
                span.normalized_char_start,
                span.normalized_char_end,
                span.raw_char_start,
                span.raw_char_end,
                span.raw_byte_start,
                span.raw_byte_end,
            ),
            (None, None, None, None, None, None),
        )

    def test_existing_positional_detection_and_taint_construction_remains_compatible(self):
        detection = Detection("prompt_injection", Risk.HIGH, "doc-1", "ignore", "matched")
        taint = Taint("instruction", "doc-1", "untrusted", Risk.HIGH)

        self.assertIsNone(detection.span)
        self.assertIsNone(taint.span)


if __name__ == "__main__":
    unittest.main()
