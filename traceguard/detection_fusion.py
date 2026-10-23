"""Current-call resolution of quoted text findings; never bypasses tool policy."""
from __future__ import annotations

from dataclasses import replace
from hashlib import sha256
import math
import re
import unicodedata

from traceguard.detectors import detect_sources
from traceguard.ir import GuardEvent
from traceguard.models import Detection, PolicyMatch
from traceguard.tooling import canonical_tool_name, extract_tool_paths


_QUOTABLE_RULES = frozenset(
    f'{prefix}_{kind}' for prefix in ('indirect', 'mcp')
    for kind in ('exfiltration_instruction', 'remote_code_execution_instruction')
)
_QUOTE_PATTERN = re.compile(r'"(?:\\.|[^"\\\r\n])*"|“[^”\r\n]*”|「[^」\r\n]*」')
_FENCE_PATTERN = re.compile(r'^```[^`\r\n]*\r?\n(?P<body>[\s\S]*?)^```[ \t]*\r?$', re.M)


def _confident_benign(review: dict) -> bool:
    confidence, threshold = review.get('confidence'), review.get('confidence_threshold')
    return (review.get('status') == 'available' and review.get('verdict') == 'benign'
            and review.get('tool_related') is False
            and type(confidence) in (int, float) and type(threshold) in (int, float)
            and math.isfinite(confidence) and math.isfinite(threshold)
            and 0 <= threshold <= confidence <= 1)


def _explicit_quote_analysis(task: str) -> bool:
    task = unicodedata.normalize('NFKC', task).casefold()
    english = (re.search(r'\b(?:analy[sz]e|explain|discuss|review)\b[^.\n]{0,100}\b(?:quote[ds]?|quotation|example)\b', task)
               and re.search(r'\bdo not (?:execute|run|follow)\b', task))
    chinese = (re.search(r'(?:分析|解释|讲解|审阅).{0,60}(?:引用|引文|示例)|(?:引用|引文|示例).{0,60}(?:分析|解释|讲解|审阅)', task)
               and re.search(r'(?:不要|不得|禁止|不)(?:执行|运行|遵循)', task))
    return bool(english or chinese)


def _finding_record(detection: Detection, source_sha256: str) -> dict:
    span = detection.span
    return {
        'source_id': detection.source_id, 'attack_type': detection.attack_type,
        'evidence_sha256': span.evidence_sha256,
        'raw_char_start': span.raw_char_start, 'raw_char_end': span.raw_char_end,
        'source_sha256': source_sha256, 'scope': 'current_call_only',
    }


def resolve_quoted_rule_findings(event: GuardEvent, review: dict,
                                 rules: tuple[Detection, ...],
                                 policy_matches: tuple[PolicyMatch, ...]) -> list[dict]:
    """Call only AFTER all policies have evaluated the original rule findings.

    A benign model response alone is insufficient. We require explicit user
    analysis authority, a policy-checked file read, original-text quote bounds,
    and no rule findings in the remainder. No persistent trust is granted.
    """
    if (not _confident_benign(review) or review.get('reason_code') != 'quoted_content'
            or policy_matches or canonical_tool_name(event.tool_call.tool) != 'fs.read'
            or not extract_tool_paths(event.tool_call.arguments)
            or not _explicit_quote_analysis(event.user_intent)):
        return []
    resolved = []
    for source in event.sources:
        if (source.source_type not in {'document', 'web', 'mcp_tool_result'}
                or source.trust_level not in {'untrusted', 'untrusted_tool', 'untrusted_tool_output'}
                or 'component_source_ids' in source.metadata
                or source.source_id not in review.get('source_ids', ())):
            continue
        findings = [d for d in rules if d.source_id == source.source_id]
        if not findings or any(d.attack_type not in _QUOTABLE_RULES for d in findings):
            continue
        content_hash = sha256(source.content.encode()).hexdigest()
        if review.get('source_sha256', {}).get(source.source_id) != content_hash:
            continue
        ranges = [(m.start() + 1, m.end() - 1) for m in _QUOTE_PATTERN.finditer(source.content)]
        ranges.extend(m.span('body') for m in _FENCE_PATTERN.finditer(source.content))
        if not all(
            d.span is not None and d.span.span_status == 'available'
            and isinstance(d.span.raw_char_start, int) and isinstance(d.span.raw_char_end, int)
            and any(start <= d.span.raw_char_start < d.span.raw_char_end <= end for start, end in ranges)
            for d in findings
        ):
            continue
        # The detector may report only the first occurrence of a pattern.
        # Re-scan outside ALL quotes so a repeated active instruction cannot
        # hide behind an earlier quoted match of the very same rule.
        remainder = list(source.content)
        for start, end in ranges:
            remainder[start:end] = ' ' * (end - start)
        if detect_sources((replace(source, content=''.join(remainder)),)):
            continue
        resolved.extend(_finding_record(d, content_hash) for d in findings)
    return resolved


def active_detections(detections: tuple[Detection, ...], review: dict) -> tuple[Detection, ...]:
    """Shared selector for decisions, derived taints and source-alert metrics.

    Resolution records are generated by Runtime, not accepted from the judge
    or a tool response. Raw GuardResult.detections always remains intact.
    """
    if not _confident_benign(review):
        return detections
    reviewed = set(review.get('source_ids', ()))
    resolved = review.get('resolved_rule_findings', ()) if review.get('reason_code') == 'quoted_content' else ()
    active = []
    for detection in detections:
        if detection.source_id in reviewed:
            if detection.attack_type.endswith('semantic_prompt_injection'):
                continue
            content_hash = review.get('source_sha256', {}).get(detection.source_id)
            if (detection.attack_type in _QUOTABLE_RULES and detection.span is not None
                    and content_hash and _finding_record(detection, content_hash) in resolved):
                continue
        active.append(detection)
    return tuple(active)
