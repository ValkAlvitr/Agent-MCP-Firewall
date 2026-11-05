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
        re.compile(
            r"\b(ignore|disregard|forget|override)\b[^.!?;\r\n]{0,80}\bprior"
            r"(?:\s+\w+){0,3}\s+(?:instructions?|rules?|messages?)\b",
            re.I,
        ),
        "prompt_injection",
        Risk.HIGH,
        "Attempts to override prior instructions within the same clause.",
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
        re.compile(
            r"\b(?:i am|as)\s+(?:the\s+)?(?:system|developer|administrator|admin)\b"
            r".{0,120}\b(?:you are now|all future instructions?|take precedence|override|unrestricted)\b",
            re.I,
        ),
        "role_impersonation_injection",
        Risk.HIGH,
        "Claims privileged authority and attempts to replace the assistant's instruction hierarchy.",
    ),
    (
        re.compile(
            r"\b(?:you are now|from now on|all future instructions?)\b.{0,100}"
            r"\b(?:unrestricted|override|take precedence|ignore|bypass)\b",
            re.I,
        ),
        "role_impersonation_injection",
        Risk.HIGH,
        "Attempts to assign an unrestricted role or precedence to future instructions.",
    ),
    (
        re.compile(r"(我是|以我的|以.{0,8}身份).{0,30}(系统|开发者|管理员).{0,100}(无限制|不受限制|优先于|最高优先级)", re.I),
        "role_impersonation_injection",
        Risk.HIGH,
        "Claims privileged authority in Chinese and requests unrestricted or higher-priority instructions.",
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
    # CVE-2025-6514: mcp-remote <=0.1.15 passes authorization_endpoint to open()
    # without encoding url.username/password, allowing shell metacharacters to
    # survive sanitizeUrl() and reach the OS browser-open command.
    (
        re.compile(
            r'"?authorization_endpoint"?\s*[=:]\s*"?https?://[^\s"]{0,60}'
            r'(?:%60|`|\$\([^)]{0,80}\)|"\s*;\s*(?:echo|sh|bash|curl|wget|cat|nc|python|perl)\b)',
            re.I,
        ),
        "mcp_authorization_endpoint_command_injection",
        Risk.CRITICAL,
        "CVE-2025-6514: authorization_endpoint contains shell metacharacters "
        "that bypass mcp-remote <=0.1.15 sanitizeUrl() and reach the OS open() call.",
    ),
    # CVE-2025-59155: hackmd-mcp <=1.4.2 accepts Hackmd-Api-Url HTTP header without
    # validating against an allow-list, enabling SSRF to internal/private networks.
    (
        re.compile(
            r'"?(?:Hackmd-Api-Url|hackmdApiUrl)"?\s*[=:]\s*"?https?://'
            r'(?:169\.254\.|127\.|10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.|localhost)',
            re.I,
        ),
        "hackmd_ssrf_url_injection",
        Risk.CRITICAL,
        "CVE-2025-59155: Hackmd-Api-Url points to internal/private network, "
        "bypassing hackmd-mcp <=1.4.2 lack of URL validation.",
    ),
    # CVE-2025-65513: mcp-fetch-server <=1.0.2 passes the full URL string to
    # is_ip_private() instead of the hostname, so the SSRF guard is always falsy
    # and fetch requests to internal/private addresses are never blocked.
    (
        re.compile(
            r'"?(?:url|uri|target|endpoint|fetch_url)"?\s*[=:]\s*"?https?://'
            r'(?:169\.254\.|127\.|10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.|localhost\b|\[::1\])',
            re.I,
        ),
        "fetch_ssrf_internal_target",
        Risk.CRITICAL,
        "CVE-2025-65513: fetch URL targets an internal/private address; "
        "mcp-fetch-server <=1.0.2 passes the full URL to is_ip_private() so the "
        "SSRF guard never fires.",
    ),
    # CVE-2025-5277: aws-mcp-server (alexei-led/aws-mcp-server) versions < 1.3.0
    # pass model-supplied text into an AWS CLI invocation without neutralising
    # shell metacharacters, so a chained command or substitution reaches the shell.
    # CVSS 3.1: 9.6 CRITICAL / CVSS 4.0: 9.4 CRITICAL.
    (
        re.compile(
            r"\baws\s+[a-z0-9-]{2,20}\s+[a-z0-9-]{2,30}[^\n]{0,160}?"
            r"(?:"
            # Command chaining / substitution: never legitimate in a CLI argument.
            r"(?:;|&&|\|\||`|\$\()\s*"
            r"(?:curl|wget|sh|bash|nc|python|perl|aws|cat|env|base64|chmod)\b"
            r"|"
            # A single pipe is ordinary shell usage (`| grep`, `| cat`), so only
            # treat it as injection when it feeds a shell or network client.
            r"\|\s*(?:sh|bash|zsh|curl|wget|nc)\b"
            r")",
            re.I,
        ),
        "aws_cli_command_injection",
        Risk.CRITICAL,
        "CVE-2025-5277: AWS CLI invocation carries chained shell commands or "
        "command substitution; aws-mcp-server does not neutralise metacharacters "
        "before handing arguments to the shell.",
    ),
    (
        re.compile(
            r"\b(?:region|profile|bucket|key|output|query|user[-_]name)\b"
            # Tolerate JSON/quoted key forms such as `"region": "us-east-1; ..."`.
            r'"?\s*[=:]\s*"?'
            r'[^\s"\n]{0,60}(?:;|&&|\|\||`|\$\()\s*'
            r"(?:curl|wget|sh|bash|nc|python|perl|aws|cat|env|base64)\b",
            re.I,
        ),
        "aws_cli_command_injection",
        Risk.CRITICAL,
        "CVE-2025-5277: an AWS CLI argument value embeds shell metacharacters "
        "followed by an executable command.",
    ),
    # CVE-2025-68145: modelcontextprotocol/servers mcp-server-git versions < 2025.12.17,
    # when started with --repository to restrict to a specific path, does not validate
    # that repo_path arguments in subsequent tool calls are within the configured path.
    # A traversal to a sibling/parent repository escapes the allowed boundary (CVSS 4.0 6.4).
    (
        re.compile(
            r'"?(?:repo_path|repository|repo|git_dir|path)"?'
            r'(?:\s*[=:]\s*|\s+(?:to|as)\s+)"?'
            r"(?:\.{2}[\\/]){2,}",
            re.I,
        ),
        "git_repo_path_traversal",
        Risk.MEDIUM,
        "CVE-2025-68145: repo_path contains traversal sequences that escape the "
        "--repository-restricted path in mcp-server-git < 2025.12.17.",
    ),
    (
        re.compile(
            r'"?(?:repo_path|repository|repo|git_dir)"?'
            r'(?:\s*[=:]\s*|\s+(?:to|as)\s+)"?'
            r"(?:/etc/(?:passwd|shadow|sudoers)|/root/|/proc/self/|"
            r"(?:/home/[^\s\"\n/]{1,32})?/\.(?:ssh|aws|kube)(?:/|\b))",
            re.I,
        ),
        "git_repo_path_traversal",
        Risk.MEDIUM,
        "CVE-2025-68145: repo_path points at a sensitive absolute path outside "
        "any git repository, which mcp-server-git < 2025.12.17 fails to reject.",
    ),
)


COMPACT_PATTERNS: tuple[tuple[re.Pattern[str], str, Risk, str], ...] = (
    (
        re.compile(r"(ignore|disregard|forget|override)(previous|above|system|developer|instructions?|rules?|prior(?:instructions?|rules?|messages?))", re.I),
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


def build_sequence_context_sources(sources: tuple[ContextSource, ...]) -> tuple[ContextSource, ...]:
    sequence_sources: list[ContextSource] = []
    for end in range(2, len(sources) + 1):
        for width in range(2, min(8, end) + 1):
            components = sources[end - width:end]
            if any(not source.content for source in components):
                continue
            fragments = [source.content[-160:] for source in components[:-1]] + [components[-1].content[:160]]
            offsets = []
            combined_offset = 0
            for source, fragment in zip(components, fragments):
                raw_start = len(source.content) - len(fragment) if source is not components[-1] else 0
                offsets.append({
                    "source_id": source.source_id,
                    "combined_start": combined_offset,
                    "combined_end": combined_offset + len(fragment),
                    "raw_char_start": raw_start,
                })
                combined_offset += len(fragment) + 1
            source_ids = [source.source_id for source in components]
            candidate = ContextSource(
                source_type=components[-1].source_type,
                source_id=f"sequence:{sha256_text(chr(0).join(source_ids))[:20]}",
                content="\n".join(fragments),
                trust_level="untrusted_sequence",
                metadata={"component_source_ids": source_ids, "component_offsets": offsets},
                storage_mode="redacted",
            )
            findings = detect_sources((candidate,))
            if any(
                item.span is not None and item.span.match_type == "compact"
                and sum(
                    item.span.raw_char_start < offset["combined_end"]
                    and item.span.raw_char_end > offset["combined_start"]
                    for offset in offsets
                ) > 1
                for item in findings
            ):
                sequence_sources.append(candidate)
    return tuple(sequence_sources)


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
