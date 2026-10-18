from __future__ import annotations

from hashlib import sha256
from typing import Iterable

from traceguard.ir import build_guard_event
from traceguard.models import ContextSource, GuardResult, Taint, ToolCall
from traceguard.rag_connector import RetrievalHit
from traceguard.runtime import TraceGuardRuntime


def context_sources_from_retrieval_hits(
    hits: Iterable[RetrievalHit],
    *,
    source_type: str = "rag_document",
) -> tuple[ContextSource, ...]:
    """Map retrieved memory chunks into untrusted, attributable guard sources."""
    sources = []
    for hit in hits:
        point_hash = sha256(hit.point_id.encode("utf-8")).hexdigest()[:24]
        sources.append(ContextSource(
            source_type=source_type,
            source_id=f"rag:{point_hash}:{hit.chunk_id}",
            content=hit.text,
            trust_level="untrusted_retrieved_memory",
            metadata={
                "point_hash": point_hash,
                "chunk_id": hit.chunk_id,
                "content_hash": hit.content_hash,
                "metadata_hash": hit.metadata_hash,
                "retrieval_score": hit.score,
            },
            storage_mode="redacted",
        ))
    return tuple(sources)


def evaluate_retrieved_context(
    runtime: TraceGuardRuntime,
    *,
    user_request: str,
    tool_call: ToolCall,
    hits: Iterable[RetrievalHit],
    existing_sources: tuple[ContextSource, ...] = (),
    taints: tuple[Taint, ...] = (),
    source_type: str = "rag_document",
) -> GuardResult:
    """Inspect retrieved chunks before exposing them to an agent or its tools."""
    retrieved_sources = context_sources_from_retrieval_hits(hits, source_type=source_type)
    event = build_guard_event(
        user_intent=user_request,
        agent_plan=tool_call.plan_step,
        tool_call=tool_call,
        sources=(*existing_sources, *retrieved_sources),
        entrypoint="rag_retrieval",
        runtime_context={"entrypoint": "rag_retrieval", "retrieved_chunk_count": len(retrieved_sources)},
    )
    return runtime.evaluate_event(event, taints)
