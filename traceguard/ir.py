from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
from typing import Any
from uuid import uuid4

from traceguard.attribution import (
    redact_evidence,
    redact_metadata,
    serialize_source_artifact,
    source_artifact,
)
from traceguard.audit_redaction import redact_audit
from traceguard.models import ContextSource, SourceArtifact, ToolCall

GUARD_EVENT_SCHEMA_VERSION = "guard_event.v1"


@dataclass(frozen=True)
class SourceProvenance:
    source_type: str
    source_id: str
    trust_level: str
    content_preview: str
    origin: str = "input"
    metadata: dict[str, Any] = field(default_factory=dict)
    artifact: SourceArtifact | None = None
    storage_mode: str = "redacted"

    def to_dict(self, *, storage_safe: bool = False) -> dict[str, Any]:
        payload = {
            "source_type": self.source_type,
            "source_id": self.source_id,
            "trust_level": self.trust_level,
            "content_preview": redact_evidence(self.content_preview, self.storage_mode)
            if storage_safe
            else self.content_preview,
            "origin": self.origin,
            "metadata": redact_metadata(self.metadata, self.storage_mode)
            if storage_safe
            else dict(self.metadata),
            "storage_mode": self.storage_mode,
        }
        if self.artifact is not None:
            payload["artifact"] = serialize_source_artifact(self.artifact)
        return redact_audit(payload) if storage_safe else payload


@dataclass(frozen=True)
class GuardEvent:
    event_id: str
    user_intent: str
    agent_plan: str
    tool_call: ToolCall
    sources: tuple[ContextSource, ...] = ()
    source_provenance: tuple[SourceProvenance, ...] = ()
    entrypoint: str = "runtime"
    runtime_context: dict[str, Any] = field(default_factory=dict)
    conversation_history: tuple[dict[str, Any], ...] = ()
    tool_history: tuple[dict[str, Any], ...] = ()
    schema_version: str = GUARD_EVENT_SCHEMA_VERSION

    def to_dict(self, *, storage_safe: bool = False) -> dict[str, Any]:
        payload = {
            "schema_version": self.schema_version,
            "event_id": self.event_id,
            "entrypoint": self.entrypoint,
            "user_intent": "[REDACTED]" if storage_safe else self.user_intent,
            "agent_plan": self.agent_plan,
            "tool_call": {
                "tool": self.tool_call.tool,
                "arguments": self.tool_call.arguments,
                "agent_id": self.tool_call.agent_id,
                "mcp_server": self.tool_call.mcp_server,
                "call_id": self.tool_call.call_id,
                "plan_step": self.tool_call.plan_step,
            },
            "sources": [
                {
                    "source_type": source.source_type,
                    "source_id": source.source_id,
                    "trust_level": source.trust_level,
                    "content": redact_evidence(source.content, source.storage_mode)
                    if storage_safe
                    else source.content,
                    "content_preview": redact_evidence(source.content[:200], source.storage_mode)
                    if storage_safe
                    else source.content[:200],
                    "artifact": serialize_source_artifact(source_artifact(source)),
                    "storage_mode": source.storage_mode,
                    "metadata": redact_metadata(source.metadata, source.storage_mode)
                    if storage_safe
                    else dict(source.metadata),
                }
                for source in self.sources
            ],
            "source_provenance": [
                provenance.to_dict(storage_safe=storage_safe)
                for provenance in self.source_provenance
            ],
            "runtime_context": self.runtime_context,
            "conversation_history": [
                {
                    "role": str(item.get("role", "")),
                    "source_id": str(item.get("source_id", "")),
                    "content_sha256": sha256(str(item.get("content", "")).encode("utf-8")).hexdigest(),
                    "character_length": len(str(item.get("content", ""))),
                }
                for item in self.conversation_history
            ] if storage_safe else list(self.conversation_history),
            "tool_history": [
                {
                    key: item.get(key)
                    for key in ("call_id", "tool", "agent_id", "mcp_server", "decision", "trace_id", "execution_status")
                    if key in item
                }
                for item in self.tool_history
            ] if storage_safe else list(self.tool_history),
        }
        return redact_audit(payload) if storage_safe else payload


def build_guard_event(
    *,
    user_intent: str,
    tool_call: ToolCall,
    sources: tuple[ContextSource, ...] = (),
    agent_plan: str = "",
    source_provenance: tuple[SourceProvenance, ...] | None = None,
    entrypoint: str = "runtime",
    runtime_context: dict[str, Any] | None = None,
    event_id: str | None = None,
    conversation_history: tuple[dict[str, Any], ...] = (),
    tool_history: tuple[dict[str, Any], ...] = (),
) -> GuardEvent:
    provenance = source_provenance if source_provenance is not None else tuple(_provenance_from_sources(sources))
    return GuardEvent(
        event_id=event_id or str(uuid4()),
        user_intent=user_intent,
        agent_plan=agent_plan or tool_call.plan_step,
        tool_call=tool_call,
        sources=sources,
        source_provenance=provenance,
        entrypoint=entrypoint,
        runtime_context=dict(runtime_context or {}),
        conversation_history=conversation_history,
        tool_history=tool_history,
    )


def _provenance_from_sources(sources: tuple[ContextSource, ...]) -> list[SourceProvenance]:
    return [
        SourceProvenance(
            source_type=source.source_type,
            source_id=source.source_id,
            trust_level=source.trust_level,
            content_preview=source.content[:200],
            metadata=dict(source.metadata),
            artifact=source_artifact(source),
            storage_mode=source.storage_mode,
        )
        for source in sources
    ]
