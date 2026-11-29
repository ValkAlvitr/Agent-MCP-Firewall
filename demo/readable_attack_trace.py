"""Readable, credential-filtered evidence for controlled demo invocations only.

The runtime still produces its ordinary protected audit trace. This module adds
text captured from the exact hook invocation to a detached demo evidence copy;
no node, edge, authorization decision or execution outcome is synthesized.
"""
from __future__ import annotations

from copy import deepcopy
from typing import Any

from traceguard.agent_hook import build_agent_hook_event
from traceguard.audit_redaction import redact_audit
from traceguard.detectors import build_sequence_context_sources
from traceguard.models import ContextSource


def redact_demo_evidence(value: dict[str, Any], *, context: Any = None) -> dict[str, Any]:
    """Filter text while retaining explicitly scoped audit schema identifiers.

    The visitor only enters known evidence containers. Tool arguments, returns,
    arbitrary metadata and text never receive identifier exemptions.
    """
    identifiers = {
        'id', 'type', 'trace_id', 'from', 'to', 'decision', 'control_action',
        'risk', 'action', 'entrypoint', 'call_id', 'agent_id', 'mcp_server',
        'tool', 'canonical_tool', 'source_id', 'source_type', 'trust_level',
        'rule_id', 'attack_type', 'execution_status', 'schema_version',
        'run_id', 'parent_call_id', 'correlation_parent_run_id', 'framework',
        'framework_payload_sha256', 'payload_sha256', 'context_sha256',
        'sha256', 'config_sha256', 'content_sha256', 'evidence_sha256',
        'tokenizer', 'match_type', 'span_status', 'storage_mode',
        'display_storage_mode', 'offset_basis', 'mode',
        'display_agent_plan', 'display_request', 'display_content',
        'display_content_preview', 'display_evidence', 'display_text_changed',
        'guarded_decision', 'guarded_risk', 'trace_sha256',
    }
    containers = {
        'trace', 'nodes', 'edges', 'payload', 'explain', 'detections',
        'policy_matches', 'sources', 'source_provenance', 'source_attribution',
        'span', 'spans', 'component_spans', 'artifact', 'tool_call',
        'runtime_context', 'policy_provenance', 'evidence_display',
        'tool_sequence', 'memory_recovery', 'audit_trail',
    }
    paths: set[tuple] = set()

    def visit(item: Any, path: tuple = ()) -> None:
        if isinstance(item, dict):
            for key, child in item.items():
                child_path = path + (key,)
                if key in identifiers and isinstance(child, (str, int, float, bool)):
                    paths.add(child_path)
                elif key in containers or (key == 'evidence' and not path):
                    visit(child, child_path)
        elif isinstance(item, list):
            for index, child in enumerate(item):
                visit(child, path + (index,))

    visit(value)
    return redact_audit(value, context=context, preserve_plans=True,
                        protected_paths=frozenset(paths))


def readable_attack_result(result: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    """Preserve actual hook text in this invocation's returned demo trace only."""
    readable = deepcopy(result)
    trace = readable.get("trace")
    trace_id = readable.get("trace_id")
    if not isinstance(trace, dict) or not trace_id:
        return redact_demo_evidence(readable, context=payload)
    event = build_agent_hook_event(payload)
    call_id = event.tool_call.call_id
    nodes = trace.get("nodes", [])
    if not isinstance(nodes, list) or not any(
        isinstance(node, dict) and node.get("trace_id") == trace_id
        and node.get("type") == "tool_call"
        and node.get("payload", {}).get("call_id") == call_id
        for node in nodes
    ):
        return redact_demo_evidence(readable, context=payload)

    user_source = ContextSource("user", "user_request", event.user_intent, "trusted_user")
    conversation = tuple(
        ContextSource("user" if item.get("role") == "user" else "conversation_context",
                      f"conversation:{index}", str(item.get("content", "")), "untrusted_conversation")
        for index, item in enumerate(event.conversation_history)
        if isinstance(item, dict) and item.get("role") not in {"system", "developer"}
        and isinstance(item.get("content"), str)
    )
    all_sources = (*conversation, user_source, *event.sources)
    source_map = {source.source_id: source for source in (*all_sources, *build_sequence_context_sources(all_sources))}
    detections = [item for item in readable.get("detections", []) if isinstance(item, dict)]

    def restore_alignment_text(value: Any) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if key in {"user_intent", "user_intent_preview", "user_request_preview", "original_intent"}:
                    value[key] = event.user_intent
                elif key in {"agent_plan", "agent_plan_preview"}:
                    value[key] = event.agent_plan
                elif key == "plan_step":
                    value[key] = event.tool_call.plan_step
                else:
                    restore_alignment_text(item)
        elif isinstance(value, list):
            for item in value:
                restore_alignment_text(item)

    def source_display(target: dict[str, Any], source: ContextSource) -> None:
        target["display_storage_mode"] = "credential_filtered"
        safe = redact_audit({"text": source.content}, context=[payload, result], preserve_plans=True)["text"]
        if "content" in target:
            target["content"] = safe
        if "content_preview" in target:
            target["content_preview"] = safe[:200]
        if "request" in target:
            target["request"] = safe
        target["display_text_changed"] = safe != source.content
        target["offset_basis"] = "original_source"

    def detection_text(content: dict[str, Any]) -> None:
        matches = [d for d in detections if d.get("source_id") == content.get("source_id")
                   and d.get("attack_type") == content.get("attack_type")
                   and d.get("reason") == content.get("reason")]
        texts = {d.get("evidence") for d in matches if isinstance(d.get("evidence"), str)}
        if len(texts) == 1:
            display_evidence = redact_audit(
                {"text": texts.pop()}, context=[payload, result], preserve_plans=True
            )["text"]
            content["evidence"] = display_evidence
            content["display_evidence"] = display_evidence
            content["display_storage_mode"] = "credential_filtered"

    def explanation_text(explain: Any) -> None:
        if not isinstance(explain, dict):
            return
        restore_alignment_text(explain)
        for item in explain.get("source_attribution", []):
            source = source_map.get(item.get("source_id"))
            if source:
                item["content"] = source.content
                source_display(item, source)
        for item in explain.get("detections", []):
            detection_text(item)

    explanation_text(readable.get("explain"))
    for node in nodes:
        if not isinstance(node, dict) or node.get("trace_id") != trace_id:
            continue
        content = node.get("payload")
        if not isinstance(content, dict):
            continue
        kind = node.get("type")
        if kind == "user_intent":
            content.update(request=event.user_intent, agent_plan=event.agent_plan)
            source_display(content, user_source)
        elif kind == "guard_event":
            content.update(user_intent=event.user_intent, agent_plan=event.agent_plan)
            if isinstance(content.get("tool_call"), dict):
                content["tool_call"]["plan_step"] = event.tool_call.plan_step
            for source_item in content.get("sources", []):
                source = source_map.get(source_item.get("source_id"))
                if source:
                    source_item.update(content=source.content, content_preview=source.content[:200])
                    source_display(source_item, source)
            for source_item in content.get("source_provenance", []):
                source = source_map.get(source_item.get("source_id"))
                if source:
                    source_item["content_preview"] = source.content[:200]
                    source_display(source_item, source)
        elif kind in {"context_source", "source_provenance"}:
            source = source_map.get(content.get("source_id"))
            if source:
                content["content_preview"] = source.content[:200]
                if kind == "context_source":
                    content["content"] = source.content
                source_display(content, source)
        elif kind == "tool_call" and content.get("call_id") == call_id:
            content["plan_step"] = event.tool_call.plan_step
        elif kind == "semantic_alignment":
            restore_alignment_text(content)
        elif kind == "detection":
            # An ambiguous match must not be attributed to a specific span.
            detection_text(content)
        elif kind == "decision":
            explanation_text(content.get("explain"))
    readable["evidence_display"] = {"mode": "credential_filtered", "origin": "captured_hook_input",
                                    "trace_id": trace_id, "call_id": call_id,
                                    "offset_basis": "original_source"}
    return redact_demo_evidence(readable, context=payload)
