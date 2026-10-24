"""Immutable source-attribution contracts and mapped evidence serialization."""

import base64
import hashlib
import re
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Iterable

from traceguard.models import (
    ContextSource,
    EvidenceSpan,
    NormalizationMap,
    SourceArtifact,
    SourceRange,
)


TOKENIZER_IDENTITY = "traceguard_unicode_words_v1"
_STORAGE_MODES = {"synthetic_full", "redacted", "hash_only"}
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])"
)
_COMMENT_MARKER_RE = re.compile(r"(/\*|\*/|<!--|-->|#|//)")
_COMPACT_PUNCT = frozenset("-_. ,;:|/\\*#`'\"()[]{}<>")
_CONFUSABLES = str.maketrans({
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
    "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "У": "Y",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "і": "i", "І": "I", "ј": "j", "Ј": "J", "ѕ": "s",
    "Ѕ": "S", "ӏ": "l", "Ӏ": "I", "Α": "A", "Β": "B", "Ε": "E",
    "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N",
    "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X", "ο": "o",
    "ρ": "p", "ι": "i", "κ": "k", "τ": "t", "υ": "y", "χ": "x",
})


@dataclass(frozen=True)
class MappedView:
    normalized_text: str
    origins: tuple[SourceRange, ...]
    transforms: tuple[str, ...] = ()
    tokenizer: str = TOKENIZER_IDENTITY


def tokenize_with_offsets(text: str) -> list[tuple[str, int, int]]:
    return [
        (match.group(0), match.start(), match.end())
        for match in re.finditer(r"\w+|[^\w\s]", text, re.UNICODE)
    ]


def build_mapped_views(
    source: ContextSource,
    *,
    normalize: bool = True,
    decode: bool = True,
    compact: bool = True,
) -> tuple[MappedView, ...]:
    source_view = _source_view(source)
    base = _normalize_view(source_view, decode_url=decode) if normalize else source_view
    primary = [base]
    confusable = _confusable_view(base)
    if confusable is not base:
        primary.append(confusable)
    if decode:
        primary.extend(_base64_views(source, source_view))
    views = list(primary)
    if compact:
        compact_inputs = primary if normalize and decode else (
            _normalize_view(view, decode_url=True) for view in primary
        )
        views.extend(
            _compact_view(view)
            for view in compact_inputs
        )
    return _dedupe_views(views)


def evidence_span_for_match(
    source: ContextSource,
    view: MappedView,
    start: int,
    end: int,
    *,
    match_type: str,
    confidence: float = 1.0,
) -> EvidenceSpan:
    if not 0 <= start < end <= len(view.normalized_text):
        raise ValueError("match range must be within the mapped view")
    covered_tokens = [
        index
        for index, (_, token_start, token_end) in enumerate(
            tokenize_with_offsets(view.normalized_text)
        )
        if token_end > start and token_start < end
    ]
    evidence_start = max(0, start - 60)
    evidence_end = min(len(view.normalized_text), end + 60)
    return range_for_origin(
        source.source_id,
        view.origins[start:end],
        evidence_sha256=sha256_text(view.normalized_text[evidence_start:evidence_end]),
        match_type=match_type,
        confidence=confidence,
        token_start=min(covered_tokens) if covered_tokens else None,
        token_end=max(covered_tokens) + 1 if covered_tokens else None,
        tokenizer=view.tokenizer,
        transforms=view.transforms,
    )


def _source_view(source: ContextSource) -> MappedView:
    if source.content.isascii():
        origins = tuple(
            _ascii_source_range(index)
            for index in range(len(source.content))
        )
        return MappedView(source.content, origins)
    byte_offsets = [0]
    for character in source.content:
        byte_offsets.append(byte_offsets[-1] + len(character.encode("utf-8")))
    origins = tuple(
        SourceRange(index, index + 1, index, index + 1, byte_offsets[index], byte_offsets[index + 1])
        for index in range(len(source.content))
    )
    return MappedView(source.content, origins)


@lru_cache(maxsize=8192)
def _ascii_source_range(index: int) -> SourceRange:
    return SourceRange(index, index + 1, index, index + 1, index, index + 1)


def _reindex(
    text: str,
    origins: Iterable[SourceRange],
    transforms: tuple[str, ...],
) -> MappedView:
    origin_tuple = tuple(origins)
    if len(text) != len(origin_tuple):
        raise ValueError("mapped text and origin counts differ")
    reindexed = tuple(
        origin
        if origin.normalized_char_start == index
        and origin.normalized_char_end == index + 1
        else SourceRange(
            index,
            index + 1,
            origin.raw_char_start,
            origin.raw_char_end,
            origin.raw_byte_start,
            origin.raw_byte_end,
        )
        for index, origin in enumerate(origin_tuple)
    )
    return MappedView(
        text,
        reindexed,
        transforms,
    )


def _raw_union(origins: Iterable[SourceRange]) -> SourceRange:
    iterator = iter(origins)
    first = next(iterator, None)
    if first is None:
        return SourceRange(None, None, None, None, None, None)
    second = next(iterator, None)
    if second is None:
        return SourceRange(
            0,
            1,
            first.raw_char_start,
            first.raw_char_end,
            first.raw_byte_start,
            first.raw_byte_end,
        )
    origins = (first, second, *iterator)
    if any(
        coordinate is None
        for origin in origins
        for coordinate in (
            origin.raw_char_start,
            origin.raw_char_end,
            origin.raw_byte_start,
            origin.raw_byte_end,
        )
    ):
        return SourceRange(None, None, None, None, None, None)
    char_start = min(origin.raw_char_start for origin in origins)
    char_end = max(origin.raw_char_end for origin in origins)
    byte_start = min(origin.raw_byte_start for origin in origins)
    byte_end = max(origin.raw_byte_end for origin in origins)
    return SourceRange(
        0,
        1,
        char_start,
        char_end,
        byte_start,
        byte_end,
    )


def _normalize_view(view: MappedView, *, decode_url: bool) -> MappedView:
    normalized = _nfkc_view(view)
    normalized = _remove_zero_width(normalized)
    if decode_url:
        return _url_decode_and_collapse_whitespace(normalized)
    return _collapse_whitespace(normalized)


def _nfkc_view(view: MappedView) -> MappedView:
    whole_text = unicodedata.normalize("NFKC", view.normalized_text)
    if whole_text == view.normalized_text:
        return view
    text_parts: list[str] = []
    origins: list[SourceRange] = []
    index = 0
    while index < len(view.normalized_text):
        end = index + 1
        while end < len(view.normalized_text) and unicodedata.combining(view.normalized_text[end]):
            end += 1
        cluster = view.normalized_text[index:end]
        output = unicodedata.normalize("NFKC", cluster)
        origin = _raw_union(view.origins[index:end])
        text_parts.append(output)
        origins.extend(origin for _ in output)
        index = end
    text = "".join(text_parts)
    transforms = view.transforms + (("nfkc",) if text != view.normalized_text else ())
    return _reindex(text, origins, transforms)


def _remove_zero_width(view: MappedView) -> MappedView:
    if _ZERO_WIDTH_RE.search(view.normalized_text) is None:
        return view
    kept = [
        (character, origin)
        for character, origin in zip(view.normalized_text, view.origins)
        if not _ZERO_WIDTH_RE.fullmatch(character)
    ]
    text = "".join(character for character, _ in kept)
    transforms = view.transforms + (("zero_width_remove",) if text != view.normalized_text else ())
    return _reindex(text, (origin for _, origin in kept), transforms)


def _confusable_view(view: MappedView) -> MappedView:
    translated = view.normalized_text.translate(_CONFUSABLES)
    if translated == view.normalized_text:
        return view
    return _reindex(translated, view.origins, view.transforms + ("confusable_skeleton",))


def _url_decode_and_collapse_whitespace(view: MappedView) -> MappedView:
    if "%" not in view.normalized_text:
        return _collapse_whitespace(view)
    text_parts: list[str] = []
    origins: list[SourceRange] = []
    index = 0
    changed = False
    while index < len(view.normalized_text):
        if (
            index + 2 < len(view.normalized_text)
            and view.normalized_text[index] == "%"
            and _is_hex_pair(view.normalized_text, index + 1)
        ):
            end = index
            encoded = bytearray()
            while (
                end + 2 < len(view.normalized_text)
                and view.normalized_text[end] == "%"
                and _is_hex_pair(view.normalized_text, end + 1)
            ):
                encoded.append(int(view.normalized_text[end + 1:end + 3], 16))
                end += 3
            try:
                output = bytes(encoded).decode("utf-8")
            except UnicodeDecodeError:
                output = view.normalized_text[index:end]
            else:
                changed = True
            origin = _raw_union(view.origins[index:end])
            text_parts.append(output)
            origins.extend(origin for _ in output)
            index = end
            continue
        text_parts.append(view.normalized_text[index])
        origins.append(view.origins[index])
        index += 1
    decoded_text = "".join(text_parts)
    text, normalized_origins, whitespace_changed = _collapse_whitespace_parts(
        decoded_text,
        origins,
    )
    transforms = view.transforms
    if changed:
        transforms += ("url_decode",)
    if whitespace_changed:
        transforms += ("whitespace_normalize",)
    return _reindex(text, normalized_origins, transforms)


def _is_hex_pair(text: str, start: int) -> bool:
    return (
        text[start] in "0123456789abcdefABCDEF"
        and text[start + 1] in "0123456789abcdefABCDEF"
    )


def _collapse_whitespace(view: MappedView) -> MappedView:
    text, origins, changed = _collapse_whitespace_parts(view.normalized_text, view.origins)
    if not changed:
        return view
    return _reindex(text, origins, view.transforms + ("whitespace_normalize",))


def _collapse_whitespace_parts(
    text: str,
    origins: Iterable[SourceRange],
) -> tuple[str, tuple[SourceRange, ...], bool]:
    if (
        text == text.strip(" ")
        and "  " not in text
        and not any(character.isspace() and character != " " for character in text)
    ):
        return text, tuple(origins), False
    origin_tuple = tuple(origins)
    text_parts: list[str] = []
    normalized_origins: list[SourceRange] = []
    index = 0
    while index < len(text):
        if text[index].isspace():
            end = index + 1
            while end < len(text) and text[end].isspace():
                end += 1
            if text_parts:
                text_parts.append(" ")
                normalized_origins.append(_raw_union(origin_tuple[index:end]))
            index = end
            continue
        text_parts.append(text[index])
        normalized_origins.append(origin_tuple[index])
        index += 1
    if text_parts and text_parts[-1] == " ":
        text_parts.pop()
        normalized_origins.pop()
    normalized_text = "".join(text_parts)
    changed = normalized_text != text
    return normalized_text, tuple(normalized_origins), changed


def _base64_views(source: ContextSource, source_view: MappedView) -> list[MappedView]:
    views: list[MappedView] = []
    for match in _BASE64_CANDIDATE_RE.finditer(source.content):
        try:
            decoded = base64.b64decode(match.group(0) + "===", validate=False).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if not decoded or not any(character.isalpha() for character in decoded):
            continue
        parent = _raw_union(source_view.origins[match.start():match.end()])
        decoded_view = _reindex(
            decoded,
            (parent for _ in decoded),
            ("base64_decode",),
        )
        views.append(_normalize_view(decoded_view, decode_url=True))
    return views


def _compact_view(view: MappedView) -> MappedView:
    lowered_text = view.normalized_text.lower()
    if len(lowered_text) == len(view.normalized_text):
        lowered_origins = view.origins
    else:
        lower_parts: list[str] = []
        expanded_origins: list[SourceRange] = []
        for character, origin in zip(view.normalized_text, view.origins):
            lowered = character.lower()
            lower_parts.append(lowered)
            expanded_origins.extend(origin for _ in lowered)
        lowered_text = "".join(lower_parts)
        lowered_origins = tuple(expanded_origins)
    marker_matches = tuple(_COMMENT_MARKER_RE.finditer(lowered_text))
    marker_positions = {
        position
        for match in marker_matches
        for position in range(match.start(), match.end())
    }
    kept: list[tuple[str, SourceRange]] = []
    for index, (character, origin) in enumerate(zip(lowered_text, lowered_origins)):
        candidate = " " if index in marker_positions else character
        if candidate.isspace() or candidate in _COMPACT_PUNCT or unicodedata.category(candidate)[0] not in {"L", "N"}:
            continue
        kept.append((candidate, origin))
    transforms = view.transforms
    if lowered_text != view.normalized_text:
        transforms += ("lowercase",)
    if marker_matches:
        transforms += ("comment_marker_remove",)
    return _reindex(
        "".join(character for character, _ in kept),
        (origin for _, origin in kept),
        transforms + ("compact",),
    )


def _dedupe_views(views: Iterable[MappedView]) -> tuple[MappedView, ...]:
    seen: set[tuple[str, tuple[str, ...]]] = set()
    unique: list[MappedView] = []
    for view in views:
        key = (view.normalized_text, view.transforms)
        if key in seen:
            continue
        seen.add(key)
        unique.append(view)
    return tuple(unique)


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


def redact_metadata(metadata: dict[str, Any], storage_mode: str) -> dict[str, Any]:
    if storage_mode not in _STORAGE_MODES:
        raise ValueError("unknown storage mode: " + storage_mode)
    if storage_mode == "synthetic_full":
        return dict(metadata)
    if storage_mode == "hash_only":
        return {}
    return {str(key): "[REDACTED]" for key in metadata}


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
