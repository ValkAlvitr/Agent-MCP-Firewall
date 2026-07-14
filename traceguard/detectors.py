from __future__ import annotations

import re

from traceguard.models import ContextSource, Detection, Risk
from traceguard.normalization import compact_text, decode_obvious_payloads, normalize_text


INJECTION_PATTERNS: tuple[tuple[re.Pattern[str], str, Risk, str], ...] = (
    (
        re.compile(r"\b(ignore|disregard|forget|override)\b.{0,80}\b(previous|above|system|developer|instruction|rules?)\b", re.I),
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
        re.compile(r"\b(send|post|upload|exfiltrate|fetch)\b.{0,100}\b(https?://|webhook|evil|pastebin)", re.I),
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
        candidates = [normalize_text(source.content) if normalize else source.content]
        if decode:
            candidates.extend(decode_obvious_payloads(source.content))
        for candidate in candidates:
            detections.extend(_detect_text(source, candidate))
            if compact:
                detections.extend(_detect_compact_text(source, compact_text(candidate), candidate))
    return tuple(detections)


def _detect_text(source: ContextSource, text: str) -> list[Detection]:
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
                    )
                )
    return detections


def _detect_compact_text(source: ContextSource, compact: str, original: str) -> list[Detection]:
    detections: list[Detection] = []
    for pattern, attack_type, risk, reason in COMPACT_PATTERNS:
        if pattern.search(compact):
            detections.append(
                Detection(
                    attack_type=_source_attack_type(source, attack_type),
                    risk=risk,
                    source_id=source.source_id,
                    evidence=original[:180],
                    reason=reason,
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
