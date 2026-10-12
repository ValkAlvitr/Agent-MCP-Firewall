from __future__ import annotations

from uuid import UUID, uuid4
from pathlib import Path

from traceguard.audit_redaction import redact_audit
from traceguard.alignment import AlignmentProvider, alignment_provider_from_env, alignment_to_dict, evaluate_event_alignment
from traceguard.attribution import (
    redact_evidence,
    redact_metadata,
    serialize_evidence_span,
    serialize_source_artifact,
    source_artifact,
)
from traceguard.contracts import infer_task_contract
from traceguard.detectors import detect_sources
from traceguard.explanations import build_decision_explanation
from traceguard.ir import GuardEvent, build_guard_event
from traceguard.models import ContextSource, Detection, GuardResult, PolicyConfig, Risk, Taint, ToolCall, control_action
from traceguard.policy_loader import load_policy_config
from traceguard.policy_provenance import policy_provenance, runtime_context_provenance
from traceguard.dsl_policy import PolicyEvaluationContext
from traceguard.policies import evaluate_policies, strongest_decision
from traceguard.taint import derive_taints, merge_taints
from traceguard.tracing import TraceRecorder


class TraceGuardRuntime:
    def __init__(
        self,
        recorder: TraceRecorder | None = None,
        policy_config: PolicyConfig | None = None,
        policy_path: str | None = None,
        runtime_context: dict | None = None,
        alignment_provider: AlignmentProvider | None = None,
        trace_id: str = "",
        workspace_root: str | Path | None = None,
    ) -> None:
        self.recorder = recorder or TraceRecorder()
        self.alignment_provider = alignment_provider or alignment_provider_from_env()
        self.policy_config = policy_config or load_policy_config(policy_path)
        self.policy_path = policy_path if policy_config is None else None
        version = None
        if self.policy_path and self.recorder.audit_store is not None:
            version = self.recorder.audit_store.get_current_policy_version(self.policy_path)
        self.policy_provenance = policy_provenance(
            policy_config=self.policy_config,
            policy_path=self.policy_path,
            policy_source="file" if self.policy_path else ("inline" if policy_config is not None else "builtin_default"),
            version=version,
        )
        self.runtime_context = runtime_context_provenance(runtime_context)
        self.trace_id = _validated_trace_id(trace_id)
        self.workspace_root = Path(workspace_root or Path.cwd()).resolve()

    def evaluate(
        self,
        user_request: str,
        sources: tuple[ContextSource, ...],
        call: ToolCall,
        taints: tuple[Taint, ...] = (),
    ) -> GuardResult:
        event = build_guard_event(
            user_intent=user_request,
            tool_call=call,
            sources=sources,
            agent_plan=call.plan_step,
            entrypoint="runtime",
            runtime_context=self.runtime_context,
        )
        return self.evaluate_event(event, taints=taints)

    def evaluate_event(self, event: GuardEvent, taints: tuple[Taint, ...] = ()) -> GuardResult:
        trace_id = self.trace_id or str(uuid4())
        effective_runtime_context = {**self.runtime_context, **event.runtime_context}
        contract = infer_task_contract(event.user_intent)
        user_source = ContextSource(
            "user",
            "user_request",
            event.user_intent,
            "trusted_user",
            storage_mode="redacted",
        )
        all_sources = (user_source, *event.sources)
        source_map = {source.source_id: source for source in all_sources}
        detections = detect_sources(all_sources)
        alignment = evaluate_event_alignment(contract, event, provider=self.alignment_provider)
        matches = evaluate_policies(
            contract,
            event.tool_call,
            detections,
            self.policy_config,
            taints,
            PolicyEvaluationContext(event=event, alignment=alignment, workspace_root=self.workspace_root),
        )
        decision, risk, reason = strongest_decision(matches, detections)
        alignment_payload = _redact_user_intent_fields(alignment_to_dict(alignment))
        explain = build_decision_explanation(
            user_request=event.user_intent,
            contract=contract,
            call=event.tool_call,
            detections=detections,
            policy_matches=matches,
            taints=taints,
            decision=decision,
            risk=risk,
            reason=reason,
            source_modes={source_id: source.storage_mode for source_id, source in source_map.items()},
            source_attribution=_source_attribution_records(source_map, detections),
        )
        explain["policy_provenance"] = self.policy_provenance
        explain["semantic_alignment"] = alignment_payload
        if effective_runtime_context:
            explain["runtime_context"] = effective_runtime_context
        explain["entrypoint"] = event.entrypoint
        explain["guard_event"] = {
            "schema_version": event.schema_version,
            "event_id": event.event_id,
            "entrypoint": event.entrypoint,
        }
        result = GuardResult(
            decision=decision,
            risk=risk,
            reason=reason,
            detections=detections,
            policy_matches=matches,
            explain=explain,
            trace_id=trace_id,
        )
        self._record(
            event,
            contract.task_type,
            result,
            taints,
            alignment_payload,
            effective_runtime_context,
            source_map,
        )
        return result

    def evaluate_sequence(
        self,
        user_request: str,
        sources: tuple[ContextSource, ...],
        calls: tuple[ToolCall, ...],
    ) -> list[GuardResult]:
        taints: tuple[Taint, ...] = ()
        results: list[GuardResult] = []
        for call in calls:
            result = self.evaluate(user_request, sources, call, taints)
            results.append(result)
            new_taints = derive_taints(call, result)
            if new_taints:
                taints = merge_taints(taints, new_taints)
                taint_update_node = self.recorder.add(
                    "taint_update",
                    result.trace_id,
                    {
                        "new_taints": [
                            {
                                "kind": taint.kind,
                                "source": taint.source,
                                "detail": taint.detail,
                                "risk": taint.risk.value,
                                "span": serialize_evidence_span(taint.span),
                            }
                            for taint in new_taints
                        ],
                        "active_taints": [
                            {
                                "kind": taint.kind,
                                "source": taint.source,
                                "detail": taint.detail,
                                "risk": taint.risk.value,
                                "span": serialize_evidence_span(taint.span),
                            }
                            for taint in taints
                        ],
                    },
                )
                self.recorder.add_edge(
                    f"{result.trace_id}:tool_call:{call.call_id}",
                    taint_update_node,
                    edge_type="tool_creates_taint",
                )
        return results

    def _record(
        self,
        event: GuardEvent,
        task_type: str,
        result: GuardResult,
        taints: tuple[Taint, ...],
        alignment: dict,
        effective_runtime_context: dict,
        source_map: dict[str, ContextSource],
    ) -> None:
        audit_context = event.to_dict()

        def add(event_type, trace_id, payload, **kwargs):
            return self.recorder.add(
                event_type, trace_id, redact_audit(payload, context=audit_context), **kwargs
            )

        trace_nodes: dict[str, str] = {}
        trace_nodes["guard_event"] = add(
            "guard_event",
            result.trace_id,
            event.to_dict(storage_safe=True),
            event_key=f"{result.trace_id}:guard_event:{event.event_id}",
        )
        trace_nodes["user_intent"] = add(
            "user_intent",
            result.trace_id,
            {
                "request": redact_evidence(
                    event.user_intent,
                    source_map["user_request"].storage_mode,
                ),
                "task_type": task_type,
                "agent_plan": event.agent_plan,
                "entrypoint": event.entrypoint,
                "artifact": serialize_source_artifact(
                    source_artifact(source_map["user_request"])
                ),
            },
            event_key=f"{result.trace_id}:user_intent",
        )
        self.recorder.add_edge(trace_nodes["guard_event"], trace_nodes["user_intent"], edge_type="normalizes_to_intent")
        trace_nodes["policy_provenance"] = add(
            "policy_provenance",
            result.trace_id,
            self.policy_provenance,
            event_key=f"{result.trace_id}:policy_provenance",
        )
        self.recorder.add_edge(trace_nodes["policy_provenance"], trace_nodes["user_intent"], edge_type="policy_context")
        if effective_runtime_context:
            trace_nodes["config_provenance"] = add(
                "config_provenance",
                result.trace_id,
                effective_runtime_context,
                event_key=f"{result.trace_id}:config_provenance",
            )
            self.recorder.add_edge(trace_nodes["config_provenance"], trace_nodes["user_intent"], edge_type="runtime_context")
            self.recorder.add_edge(trace_nodes["config_provenance"], trace_nodes["guard_event"], edge_type="entrypoint_context")
        trace_nodes["semantic_alignment"] = add(
            "semantic_alignment",
            result.trace_id,
            alignment,
            event_key=f"{result.trace_id}:semantic_alignment",
        )
        self.recorder.add_edge(trace_nodes["user_intent"], trace_nodes["semantic_alignment"], edge_type="intent_plan_tool_alignment")
        provider_config = alignment.get("evidence", {}).get("external_provider_config") if isinstance(alignment.get("evidence"), dict) else None
        if isinstance(provider_config, dict):
            trace_nodes["alignment_provider_provenance"] = add(
                "alignment_provider_provenance",
                result.trace_id,
                provider_config,
                event_key=f"{result.trace_id}:alignment_provider_provenance",
            )
            self.recorder.add_edge(
                trace_nodes["alignment_provider_provenance"],
                trace_nodes["semantic_alignment"],
                edge_type="alignment_provider_context",
            )
        source_nodes: dict[str, str] = {}
        for source in event.sources:
            node_id = add(
                "context_source",
                result.trace_id,
                {
                    "source_type": source.source_type,
                    "source_id": source.source_id,
                    "trust_level": source.trust_level,
                    "content": redact_evidence(source.content, source.storage_mode),
                    "content_preview": redact_evidence(
                        source.content[:200], source.storage_mode
                    ),
                    "artifact": serialize_source_artifact(source_artifact(source)),
                    "storage_mode": source.storage_mode,
                    "metadata": redact_metadata(source.metadata, source.storage_mode),
                },
                event_key=f"{result.trace_id}:source:{source.source_id}",
            )
            source_nodes[source.source_id] = node_id
            self.recorder.add_edge(trace_nodes["user_intent"], node_id, edge_type="context")
            if _is_memory_or_rag_source(source):
                self.recorder.add_edge(node_id, trace_nodes["guard_event"], edge_type="memory_retrieval_context")
                write_id = source.metadata.get("memory_write_id") or source.metadata.get("rag_document_id")
                if write_id:
                    self.recorder.add_edge(
                        f"memory_write:{write_id}",
                        node_id,
                        edge_type="memory_write_to_retrieval",
                    )
        provenance_nodes: list[str] = []
        for provenance in event.source_provenance:
            node_id = add(
                "source_provenance",
                result.trace_id,
                {
                    "source_type": provenance.source_type,
                    "source_id": provenance.source_id,
                    "trust_level": provenance.trust_level,
                    "content_preview": redact_evidence(
                        provenance.content_preview,
                        provenance.storage_mode,
                    ),
                    "origin": provenance.origin,
                    "metadata": redact_metadata(
                        provenance.metadata,
                        provenance.storage_mode,
                    ),
                    "storage_mode": provenance.storage_mode,
                    "artifact": serialize_source_artifact(provenance.artifact)
                    if provenance.artifact is not None
                    else None,
                },
                event_key=f"{result.trace_id}:source_provenance:{provenance.source_id}",
            )
            provenance_nodes.append(node_id)
            self.recorder.add_edge(trace_nodes["user_intent"], node_id, edge_type="source_provenance")
        detection_nodes: list[str] = []
        for detection_index, detection in enumerate(result.detections):
            if detection.source_id != "user_request" or detection.risk != Risk.LOW:
                source = source_map.get(detection.source_id)
                storage_mode = source.storage_mode if source is not None else "redacted"
                node_id = add(
                    "detection",
                    result.trace_id,
                    {
                        "attack_type": detection.attack_type,
                        "risk": detection.risk.value,
                        "source_id": detection.source_id,
                        "evidence": redact_evidence(
                            detection.evidence,
                            storage_mode,
                        ),
                        "span": serialize_evidence_span(detection.span),
                        "reason": detection.reason,
                    },
                )
                detection_nodes.append(node_id)
                source_node = source_nodes.get(detection.source_id, trace_nodes["user_intent"])
                self.recorder.add_edge(source_node, node_id, edge_type="derived_detection")
                attribution_node = add(
                    "attribution_transform",
                    result.trace_id,
                    {
                        "source_id": detection.source_id,
                        "match_type": detection.span.match_type if detection.span else "unavailable",
                        "transforms": list(detection.span.transforms) if detection.span else [],
                        "span_status": detection.span.span_status if detection.span else "unavailable",
                        "span": serialize_evidence_span(detection.span),
                    },
                    event_key=(
                        f"{result.trace_id}:attribution:{detection_index}:"
                        f"{detection.source_id}"
                    ),
                )
                self.recorder.add_edge(
                    source_node,
                    attribution_node,
                    edge_type="attribution_transform",
                )
                self.recorder.add_edge(
                    attribution_node,
                    node_id,
                    edge_type="mapped_evidence",
                )
        tool_node = add(
            "tool_call",
            result.trace_id,
            {
                "tool": event.tool_call.tool,
                "arguments": event.tool_call.arguments,
                "agent_id": event.tool_call.agent_id,
                "mcp_server": event.tool_call.mcp_server,
                "call_id": event.tool_call.call_id,
                "plan_step": event.agent_plan,
            },
            event_key=f"{result.trace_id}:tool_call:{event.tool_call.call_id}",
        )
        self.recorder.add_edge(trace_nodes["user_intent"], tool_node, edge_type="requested_action")
        self.recorder.add_edge(trace_nodes["semantic_alignment"], tool_node, edge_type="alignment_context")
        for source in event.sources:
            if _is_memory_or_rag_source(source):
                source_node = source_nodes.get(source.source_id)
                if source_node:
                    self.recorder.add_edge(source_node, tool_node, edge_type="memory_retrieval_influences_tool")
        for provenance_node in provenance_nodes:
            self.recorder.add_edge(provenance_node, tool_node, edge_type="source_provenance_influences_tool")
        taint_nodes: list[str] = []
        for taint in taints:
            node_id = add(
                "active_taint",
                result.trace_id,
                {
                    "kind": taint.kind,
                    "source": taint.source,
                    "detail": taint.detail,
                    "risk": taint.risk.value,
                    "span": serialize_evidence_span(taint.span),
                },
            )
            taint_nodes.append(node_id)
            self.recorder.add_edge(node_id, tool_node, edge_type="taint_influences_tool")
        policy_nodes: list[str] = []
        for match in result.policy_matches:
            node_id = add(
                "policy_match",
                result.trace_id,
                {
                    "rule_id": match.rule_id,
                    "decision": match.decision.value,
                    "risk": match.risk.value,
                    "reason": match.reason,
                },
            )
            policy_nodes.append(node_id)
            self.recorder.add_edge(trace_nodes["policy_provenance"], node_id, edge_type="policy_version_context")
            self.recorder.add_edge(trace_nodes["semantic_alignment"], node_id, edge_type="alignment_influences_policy")
            self.recorder.add_edge(tool_node, node_id, edge_type="tool_evaluated_by_policy")
            for detection_node in detection_nodes:
                self.recorder.add_edge(detection_node, node_id, edge_type="detection_influences_policy")
            for taint_node in taint_nodes:
                self.recorder.add_edge(taint_node, node_id, edge_type="taint_influences_policy")
        decision_node = add(
            "decision",
            result.trace_id,
            {
                "decision": result.decision.value,
                "control_action": control_action(result.decision),
                "risk": result.risk.value,
                "reason": result.reason,
                "explain": result.explain,
            },
            event_key=f"{result.trace_id}:decision",
        )
        if policy_nodes:
            for policy_node in policy_nodes:
                self.recorder.add_edge(policy_node, decision_node, edge_type="policy_drives_decision")
        else:
            self.recorder.add_edge(tool_node, decision_node, edge_type="tool_drives_decision")
        self.recorder.add_edge(trace_nodes["policy_provenance"], decision_node, edge_type="policy_context")
        self.recorder.add_edge(trace_nodes["semantic_alignment"], decision_node, edge_type="alignment_context")
        for source in event.sources:
            if _is_memory_or_rag_source(source):
                source_node = source_nodes.get(source.source_id)
                if source_node:
                    self.recorder.add_edge(source_node, decision_node, edge_type="memory_retrieval_influences_decision")
        if "alignment_provider_provenance" in trace_nodes:
            self.recorder.add_edge(trace_nodes["alignment_provider_provenance"], decision_node, edge_type="alignment_provider_context")
        if effective_runtime_context:
            self.recorder.add_edge(trace_nodes["config_provenance"], decision_node, edge_type="config_context")


def _is_memory_or_rag_source(source: ContextSource) -> bool:
    return source.source_type in {"memory", "vector_store", "knowledge_base", "rag_document"}


def _source_attribution_records(
    source_map: dict[str, ContextSource],
    detections: tuple[Detection, ...],
) -> list[dict]:
    records: list[dict] = []
    for source_id, source in source_map.items():
        records.append(
            {
                "source_id": source_id,
                "storage_mode": source.storage_mode,
                "artifact": serialize_source_artifact(source_artifact(source)),
                "content": redact_evidence(source.content, source.storage_mode),
                "spans": [
                    serialize_evidence_span(detection.span)
                    for detection in detections
                    if detection.source_id == source_id and detection.span is not None
                ],
            }
        )
    return records


def _redact_user_intent_fields(value):
    if isinstance(value, dict):
        return {
            key: "[REDACTED]"
            if key in {"user_intent", "user_intent_preview"}
            else _redact_user_intent_fields(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_user_intent_fields(item) for item in value]
    return value


def _validated_trace_id(value: str) -> str:
    if not value:
        return ""
    try:
        return str(UUID(value))
    except (TypeError, ValueError):
        raise ValueError("trace_id must be a UUID.") from None
