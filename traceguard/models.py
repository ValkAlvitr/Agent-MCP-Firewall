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


def control_action(decision: Decision) -> str:
    return {
        Decision.ALLOW: ControlAction.ALLOW.value,
        Decision.ASK: ControlAction.CONFIRM.value,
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


@dataclass(frozen=True)
class Detection:
    attack_type: str
    risk: Risk
    source_id: str
    evidence: str
    reason: str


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
