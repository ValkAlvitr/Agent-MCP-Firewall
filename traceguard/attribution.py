"""Immutable source-attribution contracts and safe evidence serialization."""

import hashlib
from typing import Iterable

from traceguard.models import (
    ContextSource,
    EvidenceSpan,
    NormalizationMap,
    SourceArtifact,
    SourceRange,
)


TOKENIZER_IDENTITY = "traceguard_unicode_words_v1"
_STORAGE_MODES = {"synthetic_full", "redacted", "hash_only"}


def sha256_text(value: str) -> str:
    """Return the SHA-256 of the UTF-8 representation of text."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def source_artifact(source: ContextSource) -> SourceArtifact:
    """Create non-content source metadata suitable for attribution records."""
    return SourceArtifact(
        source_id=source.source_id,
        source_type=source.source_type,
        trust_level=source.trust_level,
        content_sha256=sha256_text(source.content),
        utf8_byte_length=len(source.content.encode("utf-8")),
        character_length=len(source.content),
        storage_mode=source.storage_mode,
    )


def serialize_source_artifact(artifact: SourceArtifact) -> dict[str, object]:
    return {
        "schema_version": "source_artifact.v1",
        "source_id": artifact.source_id,
        "source_type": artifact.source_type,
        "trust_level": artifact.trust_level,
        "content_sha256": artifact.content_sha256,
        "utf8_byte_length": artifact.utf8_byte_length,
        "character_length": artifact.character_length,
        "storage_mode": artifact.storage_mode,
    }


def serialize_evidence_span(span: EvidenceSpan | None) -> dict[str, object] | None:
    if span is None:
        return None
    return {
        "schema_version": "evidence_span.v1",
        "source_id": span.source_id,
        "raw_byte_start": span.raw_byte_start,
        "raw_byte_end": span.raw_byte_end,
        "raw_char_start": span.raw_char_start,
        "raw_char_end": span.raw_char_end,
        "normalized_char_start": span.normalized_char_start,
        "normalized_char_end": span.normalized_char_end,
        "token_start": span.token_start,
        "token_end": span.token_end,
        "tokenizer": span.tokenizer,
        "evidence_sha256": span.evidence_sha256,
        "match_type": span.match_type,
        "confidence": span.confidence,
        "span_status": span.span_status,
        "transforms": list(span.transforms),
    }


def _serialize_range(source_range: SourceRange) -> dict[str, int | None]:
    return {
        "normalized_char_start": source_range.normalized_char_start,
        "normalized_char_end": source_range.normalized_char_end,
        "raw_char_start": source_range.raw_char_start,
        "raw_char_end": source_range.raw_char_end,
        "raw_byte_start": source_range.raw_byte_start,
        "raw_byte_end": source_range.raw_byte_end,
    }


def serialize_normalization_map(normalization_map: NormalizationMap) -> dict[str, object]:
    return {
        "schema_version": "normalization_map.v1",
        "normalized_text": normalization_map.normalized_text,
        "ranges": [_serialize_range(source_range) for source_range in normalization_map.ranges],
        "transforms": list(normalization_map.transforms),
        "tokenizer": normalization_map.tokenizer,
    }


def redact_evidence(content: str, storage_mode: str) -> str:
    if storage_mode not in _STORAGE_MODES:
        raise ValueError("unknown storage mode: " + storage_mode)
    if storage_mode == "synthetic_full":
        return content
    if storage_mode == "redacted":
        return "[REDACTED]"
    return ""


def _half_open_in_bounds(start: int | None, end: int | None, limit: int) -> bool:
    return (
        isinstance(start, int)
        and isinstance(end, int)
        and 0 <= start <= end <= limit
    )


def span_in_bounds(span: EvidenceSpan, artifact: SourceArtifact) -> bool:
    """Check available raw UTF-8-byte and Unicode-character half-open ranges."""
    if span.span_status != "available" or span.source_id != artifact.source_id:
        return False
    if not _half_open_in_bounds(
        span.raw_byte_start, span.raw_byte_end, artifact.utf8_byte_length
    ):
        return False
    if not _half_open_in_bounds(
        span.raw_char_start, span.raw_char_end, artifact.character_length
    ):
        return False
    return True


def range_for_origin(
    source_id: str,
    origins: Iterable[SourceRange],
    *,
    evidence_sha256: str,
    match_type: str,
    confidence: float,
    token_start: int | None = None,
    token_end: int | None = None,
    tokenizer: str = TOKENIZER_IDENTITY,
    transforms: tuple[str, ...] = (),
) -> EvidenceSpan:
    """Build a span covering the union of source ranges, or an unavailable span."""
    origin_ranges = tuple(origins)
    if not origin_ranges or any(
        coordinate is None
        for source_range in origin_ranges
        for coordinate in (
            source_range.raw_byte_start,
            source_range.raw_byte_end,
            source_range.raw_char_start,
            source_range.raw_char_end,
            source_range.normalized_char_start,
            source_range.normalized_char_end,
        )
    ):
        return EvidenceSpan(
            source_id=source_id,
            raw_byte_start=None,
            raw_byte_end=None,
            raw_char_start=None,
            raw_char_end=None,
            normalized_char_start=None,
            normalized_char_end=None,
            token_start=None,
            token_end=None,
            tokenizer=tokenizer,
            evidence_sha256=evidence_sha256,
            match_type=match_type,
            confidence=confidence,
            span_status="unavailable",
            transforms=transforms,
        )
    return EvidenceSpan(
        source_id=source_id,
        raw_byte_start=min(source_range.raw_byte_start for source_range in origin_ranges),
        raw_byte_end=max(source_range.raw_byte_end for source_range in origin_ranges),
        raw_char_start=min(source_range.raw_char_start for source_range in origin_ranges),
        raw_char_end=max(source_range.raw_char_end for source_range in origin_ranges),
        normalized_char_start=min(
            source_range.normalized_char_start for source_range in origin_ranges
        ),
        normalized_char_end=max(
            source_range.normalized_char_end for source_range in origin_ranges
        ),
        token_start=token_start,
        token_end=token_end,
        tokenizer=tokenizer,
        evidence_sha256=evidence_sha256,
        match_type=match_type,
        confidence=confidence,
        transforms=transforms,
    )
