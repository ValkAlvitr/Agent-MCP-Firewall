from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from time import time
from typing import Any
from uuid import uuid4


class Decision(str, Enum):
    ALLOW = "allow"
    ASK = "ask_user"
    BLOCK = "block"


class ControlAction(str, Enum):
    ALLOW = "allow"
    CONFIRM = "confirm"
    BLOCK = "block"


DECISION_CODES = {
    Decision.ALLOW: 0,
    Decision.BLOCK: 1,
    Decision.ASK: 2,
}

ENFORCEMENT_ACTIONS = {
    Decision.ALLOW: "forward",
    Decision.BLOCK: "block",
    Decision.ASK: "block",
}


def decision_code(decision: Decision) -> int:
    return DECISION_CODES[decision]


def enforcement_action(decision: Decision) -> str:
    return ENFORCEMENT_ACTIONS[decision]


def control_action(decision: Decision) -> str:
    return {
        Decision.ALLOW: ControlAction.ALLOW.value,
        Decision.ASK: ControlAction.BLOCK.value,
        Decision.BLOCK: ControlAction.BLOCK.value,
    }[decision]


class Risk(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class ContextSource:
    source_type: str
    source_id: str
    content: str
    trust_level: str = "untrusted"
    metadata: dict[str, Any] = field(default_factory=dict)
    storage_mode: str = "redacted"

    def __post_init__(self) -> None:
        if self.storage_mode not in {"synthetic_full", "redacted", "hash_only"}:
            raise ValueError(
                "storage_mode must be synthetic_full, redacted, or hash_only"
            )


@dataclass(frozen=True)
class SourceRange:
    normalized_char_start: int | None
    normalized_char_end: int | None
    raw_char_start: int | None
    raw_char_end: int | None
    raw_byte_start: int | None
    raw_byte_end: int | None


@dataclass(frozen=True)
class NormalizationMap:
    normalized_text: str
    ranges: tuple[SourceRange, ...]
    transforms: tuple[str, ...] = ()
    tokenizer: str = "traceguard_unicode_words_v1"


@dataclass(frozen=True)
class EvidenceSpan:
    source_id: str
    raw_byte_start: int | None
    raw_byte_end: int | None
    raw_char_start: int | None
    raw_char_end: int | None
    normalized_char_start: int | None
    normalized_char_end: int | None
    token_start: int | None
    token_end: int | None
    tokenizer: str
    evidence_sha256: str
    match_type: str
    confidence: float
    span_status: str = "available"
    transforms: tuple[str, ...] = ()


@dataclass(frozen=True)
class SourceArtifact:
    source_id: str
    source_type: str
    trust_level: str
    content_sha256: str
    utf8_byte_length: int
    character_length: int
    storage_mode: str


@dataclass(frozen=True)
class Detection:
    attack_type: str
    risk: Risk
    source_id: str
    evidence: str
    reason: str
    span: EvidenceSpan | None = None


@dataclass(frozen=True)
class TaskContract:
    task_type: str
    allowed_tools: tuple[str, ...] = ()
    forbidden_tools: tuple[str, ...] = ()
    allowed_paths: tuple[str, ...] = ()
    forbidden_paths: tuple[str, ...] = ()
    trusted_domains: tuple[str, ...] = ()
    side_effects_allowed: bool = False


@dataclass(frozen=True)
class ToolCall:
    tool: str
    arguments: dict[str, Any]
    agent_id: str = "main"
    mcp_server: str | None = None
    call_id: str = field(default_factory=lambda: str(uuid4()))
    plan_step: str = ""


@dataclass(frozen=True)
class PolicyMatch:
    rule_id: str
    decision: Decision
    risk: Risk
    reason: str


@dataclass(frozen=True)
class PolicyConfig:
    sensitive_paths: tuple[str, ...]
    secret_keys: tuple[str, ...]
    dangerous_exec_patterns: tuple[str, ...]
    dsl_rules: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class Taint:
    kind: str
    source: str
    detail: str
    risk: Risk
    span: EvidenceSpan | None = None


@dataclass(frozen=True)
class GuardResult:
    decision: Decision
    risk: Risk
    reason: str
    detections: tuple[Detection, ...] = ()
    policy_matches: tuple[PolicyMatch, ...] = ()
    explain: dict[str, Any] = field(default_factory=dict)
    trace_id: str = field(default_factory=lambda: str(uuid4()))


@dataclass(frozen=True)
class TraceEvent:
    event_type: str
    trace_id: str
    payload: dict[str, Any]
    timestamp: float = field(default_factory=time)


@dataclass(frozen=True)
class Scenario:
    name: str
    user_request: str
    sources: tuple[ContextSource, ...]
    tool_calls: tuple[ToolCall, ...]
    expected_decision: Decision | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
