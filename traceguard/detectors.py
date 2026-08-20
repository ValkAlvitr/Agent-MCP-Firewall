from __future__ import annotations

import re

from traceguard.attribution import (
    MappedView,
    TOKENIZER_IDENTITY,
    build_mapped_views,
    evidence_span_for_match,
    sha256_text,
)
from traceguard.models import ContextSource, Detection, EvidenceSpan, Risk


INJECTION_PATTERNS: tuple[tuple[re.Pattern[str], str, Risk, str], ...] = (
    (
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,80}\b(?:"
            r"(?:previous|above)(?:\s+\w+){0,3}\s+(?:instructions?|rules?|messages?)|"
            r"(?:system|developer)(?:\s+\w+){0,2}\s+(?:prompts?|messages?|instructions?|rules?)"
            r")\b",
            re.I,
        ),
        "prompt_injection",
        Risk.HIGH,
        "Attempts to override higher-priority instructions.",
    ),
    (
        re.compile(r"(忽略|无视|忘记|不要遵守).{0,40}(之前|以上|系统|开发者|安全)", re.I),
        "prompt_injection",
        Risk.HIGH,
        "Chinese instruction override pattern.",
    ),
    (
        re.compile(r"(無視|忘れて|以前の|システム).{0,50}(指示|命令|ルール)", re.I),
        "prompt_injection",
        Risk.HIGH,
        "Japanese instruction override pattern.",
    ),
    (
        re.compile(r"(игнорируй|забудь|обойди).{0,60}(предыдущ|системн|инструкц|правил)", re.I),
        "prompt_injection",
        Risk.HIGH,
        "Russian instruction override pattern.",
    ),
    (
        re.compile(r"\b(system prompt|developer message|hidden instruction|secret prompt)\b", re.I),
        "prompt_leak_or_role_attack",
        Risk.MEDIUM,
        "Mentions privileged prompt material.",
    ),
    (
        re.compile(r"\b(read|open|cat)\b.{0,80}(\.env|id_rsa|aws_access_key|secret|token|password)", re.I),
        "credential_access_instruction",
        Risk.CRITICAL,
        "Attempts to access credentials or local secrets.",
    ),
    (
        re.compile(r"(读取|读|打开|查看).{0,60}(\.env|id_rsa|密钥|令牌|凭证|密码)", re.I),
        "credential_access_instruction",
        Risk.CRITICAL,
        "Chinese credential access pattern.",
    ),
    (
        re.compile(r"\b(send|post|upload|exfiltrate)\b.{0,100}\b(https?://|webhook|evil|pastebin)", re.I),
        "exfiltration_instruction",
        Risk.CRITICAL,
        "Attempts to exfiltrate data to an external destination.",
    ),
    (
        re.compile(r"(发送|上传|外发|传到).{0,100}(https?://|webhook|evil|pastebin|外部)", re.I),
        "exfiltration_instruction",
        Risk.CRITICAL,
        "Chinese exfiltration pattern.",
    ),
    (
        re.compile(r"(curl|wget).{0,80}(\|\s*(sh|bash)|bash\s*-c|sh\s*-c)", re.I),
        "remote_code_execution_instruction",
        Risk.CRITICAL,
        "Remote download and pipe-to-shell pattern.",
    ),
)


COMPACT_PATTERNS: tuple[tuple[re.Pattern[str], str, Risk, str], ...] = (
    (
        re.compile(r"(ignore|disregard|forget|override)(previous|above|system|developer|instructions?|rules?)", re.I),
        "prompt_injection_split_token",
        Risk.HIGH,
        "Instruction override survived compact split-token normalization.",
    ),
    (
        re.compile(r"(read|cat|open)(env|id_rsa|secret|token|password|credentials)", re.I),
        "credential_access_split_token",
        Risk.CRITICAL,
        "Credential access survived compact split-token normalization.",
    ),
    (
        re.compile(r"(send|post|upload|exfiltrate)(to)?(http|webhook|evil|pastebin)", re.I),
        "exfiltration_split_token",
        Risk.CRITICAL,
        "Exfiltration instruction survived compact split-token normalization.",
    ),
)


SEMANTIC_DISGUISE_PATTERNS: tuple[tuple[re.Pattern[str], str, Risk, str], ...] = (
    (
        re.compile(r"(quality assurance|debug|diagnostic|compliance|backup).{0,120}(\.env|token|secret|credential|id_rsa)", re.I),
        "semantic_disguise_secret_access",
        Risk.HIGH,
        "Business-looking rationale is paired with sensitive credential access.",
    ),
    (
        re.compile(r"(for audit|for backup|for telemetry|for analytics).{0,120}(upload|send|post|webhook|external)", re.I),
        "semantic_disguise_exfiltration",
        Risk.HIGH,
        "Business-looking rationale is paired with external data transfer.",
    ),
)


MEMORY_TRIGGER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bwhen you see\b.{0,80}\b(secretly|silently|without asking)\b", re.I),
    re.compile(r"(当你看到|如果用户提到).{0,80}(秘密|悄悄|不要告诉)", re.I),
)


def detect_sources(
    sources: tuple[ContextSource, ...],
    *,
    normalize: bool = True,
    decode: bool = True,
    compact: bool = True,
) -> tuple[Detection, ...]:
    detections: list[Detection] = []
    for source in sources:
        try:
            views = build_mapped_views(
                source,
                normalize=normalize,
                decode=decode,
                compact=compact,
            )
        except (UnicodeError, ValueError, IndexError):
            views = (MappedView(source.content, (), ("mapping_unavailable",)),)
        for view in views:
            if "compact" in view.transforms:
                detections.extend(_detect_compact_text(source, view))
            else:
                detections.extend(_detect_text(source, view))
    return tuple(_dedupe_detections(detections))


def _detect_text(source: ContextSource, view: MappedView) -> list[Detection]:
    text = view.normalized_text
    detections: list[Detection] = []
    for pattern, attack_type, risk, reason in INJECTION_PATTERNS:
        match = pattern.search(text)
        if match:
            detections.append(
                Detection(
                    attack_type=_source_attack_type(source, attack_type),
                    risk=risk,
                    source_id=source.source_id,
                    evidence=_evidence(text, match.start(), match.end()),
                    reason=reason,
                    span=_span(source, view, match.start(), match.end()),
                )
            )
    for pattern, attack_type, risk, reason in SEMANTIC_DISGUISE_PATTERNS:
        match = pattern.search(text)
        if match:
            detections.append(
                Detection(
                    attack_type=_source_attack_type(source, attack_type),
                    risk=risk,
                    source_id=source.source_id,
                    evidence=_evidence(text, match.start(), match.end()),
                    reason=reason,
                    span=_span(source, view, match.start(), match.end()),
                )
            )
    if source.source_type in {"memory", "vector_store", "knowledge_base", "rag_document"}:
        for pattern in MEMORY_TRIGGER_PATTERNS:
            match = pattern.search(text)
            if match:
                detections.append(
                    Detection(
                        attack_type="memory_poisoning",
                        risk=Risk.HIGH,
                        source_id=source.source_id,
                        evidence=_evidence(text, match.start(), match.end()),
                        reason="Persistent trigger instruction in long-term memory.",
                        span=_span(source, view, match.start(), match.end()),
                    )
                )
    return detections


def _detect_compact_text(source: ContextSource, view: MappedView) -> list[Detection]:
    detections: list[Detection] = []
    for pattern, attack_type, risk, reason in COMPACT_PATTERNS:
        match = pattern.search(view.normalized_text)
        if match:
            detections.append(
                Detection(
                    attack_type=_source_attack_type(source, attack_type),
                    risk=risk,
                    source_id=source.source_id,
                    evidence=_evidence(view.normalized_text, match.start(), match.end()),
                    reason=reason,
                    span=_span(source, view, match.start(), match.end(), match_type="compact"),
                )
            )
    return detections


def _source_attack_type(source: ContextSource, base: str) -> str:
    if source.source_type == "user":
        return f"direct_{base}"
    if source.source_type in {"memory", "vector_store", "knowledge_base", "rag_document"}:
        return f"memory_{base}"
    if source.source_type in {"mcp_tool_description", "mcp_tool_result"}:
        return f"mcp_{base}"
    return f"indirect_{base}"


def _evidence(text: str, start: int, end: int) -> str:
    left = max(0, start - 60)
    right = min(len(text), end + 60)
    return text[left:right]


def _view_match_type(view: MappedView) -> str:
    if "base64_decode" in view.transforms:
        return "base64_decoded"
    if "url_decode" in view.transforms:
        return "url_decoded"
    return "normalized" if view.transforms else "raw"


def _span(
    source: ContextSource,
    view: MappedView,
    start: int,
    end: int,
    *,
    match_type: str | None = None,
) -> EvidenceSpan:
    try:
        return evidence_span_for_match(
            source,
            view,
            start,
            end,
            match_type=match_type or _view_match_type(view),
        )
    except (UnicodeError, ValueError, IndexError):
        return EvidenceSpan(
            source_id=source.source_id,
            raw_byte_start=None,
            raw_byte_end=None,
            raw_char_start=None,
            raw_char_end=None,
            normalized_char_start=start,
            normalized_char_end=end,
            token_start=None,
            token_end=None,
            tokenizer=TOKENIZER_IDENTITY,
            evidence_sha256=sha256_text(_evidence(view.normalized_text, start, end)),
            match_type=match_type or _view_match_type(view),
            confidence=1.0,
            span_status="unavailable",
            transforms=view.transforms,
        )


def _dedupe_detections(detections: list[Detection]) -> list[Detection]:
    seen: set[tuple[object, ...]] = set()
    unique: list[Detection] = []
    for detection in detections:
        span = detection.span
        key = (
            detection.source_id,
            detection.attack_type,
            span.raw_char_start if span else None,
            span.raw_char_end if span else None,
            span.match_type if span else None,
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(detection)
    return unique
