from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from traceguard.audit_redaction import redact_audit
from traceguard.alignment import AlignmentProvider, alignment_provider_from_env, alignment_to_dict, evaluate_event_alignment
from traceguard.attribution import (
    redact_evidence,
    redact_metadata,
    serialize_evidence_span,
    serialize_source_artifact,
    source_artifact,
    tokenize_with_offsets,
)
from traceguard.contracts import infer_task_contract
from traceguard.detectors import build_sequence_context_sources, detect_sources
from traceguard.explanations import build_decision_explanation
from traceguard.ir import GuardEvent, build_guard_event
from traceguard.models import ContextSource, Decision, Detection, GuardResult, PolicyConfig, PolicyMatch, Risk, Taint, ToolCall, control_action
from traceguard.policy_loader import load_policy_config
from traceguard.policy_provenance import policy_provenance, runtime_context_provenance
from traceguard.dsl_policy import PolicyEvaluationContext
from traceguard.policies import evaluate_policies, strongest_decision
from traceguard.taint import derive_taints, merge_taints
from traceguard.tracing import TraceRecorder
from traceguard.tooling import canonical_tool_name
from traceguard.tool_bindings import ToolBindingRegistry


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
        tool_bindings: ToolBindingRegistry | None = None,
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
        self.tool_bindings = tool_bindings if tool_bindings is not None else ToolBindingRegistry()
        self._tool_bindings_provenance = self.tool_bindings.provenance if tool_bindings is not None else None
        context = dict(runtime_context or {})
        if self._tool_bindings_provenance is not None:
            context["tool_bindings"] = self._tool_bindings_provenance
        self.runtime_context = runtime_context_provenance(context)
        self.trace_id = _validated_trace_id(trace_id)
        self.workspace_root = Path(workspace_root or Path.cwd()).resolve()

    def evaluate(
        self,
        user_request: str,
        sources: tuple[ContextSource, ...],
        call: ToolCall,
        taints: tuple[Taint, ...] = (),
        *,
        tool_history: tuple[dict, ...] = (),
    ) -> GuardResult:
        event = build_guard_event(
            user_intent=user_request,
            tool_call=call,
            sources=sources,
            agent_plan=call.plan_step,
            entrypoint="runtime",
            runtime_context=self.runtime_context,
            tool_history=tool_history,
        )
        return self.evaluate_event(event, taints=taints)

    def evaluate_event(self, event: GuardEvent, taints: tuple[Taint, ...] = ()) -> GuardResult:
        original_event = event
        resolution = self.tool_bindings.resolve(event.tool_call)
        normalized_history = []
        binding_errors = [resolution.error] if resolution.status == "invalid" else []
        for previous in event.tool_history:
            normalized = dict(previous)
            arguments = previous.get("arguments", {})
            if isinstance(arguments, dict):
                history_resolution = self.tool_bindings.resolve(ToolCall(
                    tool=str(previous.get("tool", "")), arguments=arguments,
                    mcp_server=previous.get("mcp_server"),
                ))
                if history_resolution.status == "bound":
                    normalized.update(tool=history_resolution.call.tool, arguments=history_resolution.call.arguments)
                elif history_resolution.status == "invalid":
                    binding_errors.append(history_resolution.error)
            normalized_history.append(normalized)
        event = replace(event, tool_call=resolution.call, tool_history=tuple(normalized_history))
        trace_id = self.trace_id or str(uuid4())
        effective_runtime_context = {**self.runtime_context, **event.runtime_context}
        if self._tool_bindings_provenance is not None:
            effective_runtime_context["tool_bindings"] = dict(self._tool_bindings_provenance)
        contract = infer_task_contract(event.user_intent)
        user_source = ContextSource(
            "user",
            "user_request",
            event.user_intent,
            "trusted_user",
            storage_mode="redacted",
        )
        conversation_sources = tuple(
            ContextSource(
                source_type="user" if item.get("role") == "user" else "conversation_context",
                source_id=f"conversation:{index}",
                content=str(item.get("content", "")),
                trust_level="untrusted_conversation",
                storage_mode="redacted",
            )
            for index, item in enumerate(event.conversation_history)
            if isinstance(item, dict) and item.get("role") not in {"system", "developer"}
            and isinstance(item.get("content"), str)
        )
        if conversation_sources:
            event = replace(event, sources=(*conversation_sources, *event.sources))
        all_sources = (*conversation_sources, user_source, *event.sources[len(conversation_sources):])
        sequence_sources = build_sequence_context_sources(all_sources)
        if sequence_sources:
            event = replace(event, sources=(*event.sources, *sequence_sources))
            all_sources = (*all_sources, *sequence_sources)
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
        if binding_errors:
            matches = (*matches, PolicyMatch(
                "tool_binding_invalid", Decision.BLOCK, Risk.HIGH,
                "Trusted tool binding validation failed; parameters or server identity require review.",
            ))
        decision, risk, reason = strongest_decision(matches, detections)
        alignment_payload = _redact_user_intent_fields(alignment_to_dict(alignment))
        explain = build_decision_explanation(
            user_request=event.user_intent,
            contract=contract,
            call=original_event.tool_call,
            detections=detections,
            policy_matches=matches,
            taints=taints,
            decision=decision,
            risk=risk,
            reason=reason,
            source_modes={source_id: source.storage_mode for source_id, source in source_map.items()},
            source_attribution=_source_attribution_records(source_map, detections),
        )
        explain["tool_call"]["canonical_tool"] = canonical_tool_name(event.tool_call.tool)
        if resolution.status != "unbound":
            explain["tool_binding"] = {
                "status": resolution.status,
                "capability": resolution.binding.capability if resolution.binding else None,
                "binding_sha256": resolution.binding.sha256 if resolution.binding else None,
                "configuration_source": "runtime_operator",
            }
        explain["policy_provenance"] = self.policy_provenance
        explain["semantic_alignment"] = alignment_payload
        sequence_history = [
            {
                "call_id": str(item.get("call_id", "")),
                "tool": str(item.get("tool", "")),
                "agent_id": str(item.get("agent_id", "")),
                "mcp_server": str(item.get("mcp_server", "") or ""),
                "decision": str(item.get("decision", "")),
                "execution_status": str(item.get("execution_status", "")),
            }
            for item in event.tool_history
        ]
        sequence_conflicts = [
            conflict for conflict in alignment_payload.get("conflicts", [])
            if str(conflict.get("kind", "")).startswith("sequence_")
        ]
        explain["tool_sequence"] = sequence_history + [{
            "call_id": event.tool_call.call_id,
            "tool": event.tool_call.tool,
            "agent_id": event.tool_call.agent_id,
            "mcp_server": event.tool_call.mcp_server or "",
            "decision": decision.value,
            "execution_status": "evaluated_not_executed",
        }]
        explain["sequence_analysis"] = {
            "original_intent": redact_evidence(event.user_intent, "redacted"),
            "conflicts": sequence_conflicts,
            "assessment": (
                "A sensitive read is followed by a network or sub-agent transfer attempt."
                if any(item.get("kind") == "sequence_sensitive_read_then_transfer" for item in sequence_conflicts)
                else "No cross-call sequence conflict was identified."
            ),
            **_sequence_assessment(event, contract.task_type, detections, sequence_conflicts),
        }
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
            replace(event, tool_call=original_event.tool_call, tool_history=original_event.tool_history),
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
        tool_history: list[dict] = []
        results: list[GuardResult] = []
        for call in calls:
            result = self.evaluate(user_request, sources, call, taints, tool_history=tuple(tool_history))
            results.append(result)
            canonical_call = self.tool_bindings.resolve(call).call
            tool_history.append({
                "tool": canonical_call.tool,
                "original_tool": call.tool,
                "arguments": _tool_history_arguments(canonical_call.arguments),
                "call_id": call.call_id,
                "agent_id": call.agent_id,
                "mcp_server": call.mcp_server,
                "plan_step": call.plan_step,
                "decision": result.decision.value,
                "trace_id": result.trace_id,
                "execution_status": "evaluated_not_executed",
            })
            new_taints = derive_taints(canonical_call, result)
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
                self.recorder.persist_pending_edges(result.trace_id)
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
            self.recorder.add_edge(node_id, trace_nodes["semantic_alignment"], edge_type="context")
            if source.metadata.get("origin_node_key"):
                self.recorder.add_edge(str(source.metadata["origin_node_key"]), node_id, edge_type="registered_description_consumed")
            producer_call_id = source.metadata.get("call_id")
            producer_trace_id = source.metadata.get("trace_id")
            if producer_call_id and producer_trace_id:
                self.recorder.add_edge(
                    f"{producer_trace_id}:tool_result:{producer_call_id}",
                    node_id,
                    edge_type="tool_result_consumed",
                )
            for component_id in source.metadata.get("component_source_ids", []):
                component_node = source_nodes.get(str(component_id))
                if component_node:
                    self.recorder.add_edge(component_node, node_id, edge_type="sequence_fragment")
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
        for previous_call in event.tool_history[-1:]:
            previous_trace = str(previous_call.get("trace_id", ""))
            previous_call_id = str(previous_call.get("call_id", ""))
            if previous_trace and previous_call_id:
                self.recorder.add_edge(
                    f"{previous_trace}:tool_call:{previous_call_id}",
                    tool_node,
                    edge_type="session_call_sequence",
                )
        parent_call_id = effective_runtime_context.get("parent_call_id")
        if parent_call_id:
            for previous_call in event.tool_history:
                if previous_call.get("call_id") == parent_call_id:
                    self.recorder.add_edge(
                        f"{previous_call['trace_id']}:tool_call:{parent_call_id}",
                        tool_node,
                        edge_type="agent_delegation",
                    )
        for source in event.sources:
            if _is_memory_or_rag_source(source):
                source_node = source_nodes.get(source.source_id)
                if source_node:
                    self.recorder.add_edge(source_node, tool_node, edge_type="memory_retrieval_influences_tool")
        for provenance_node in provenance_nodes:
            self.recorder.add_edge(provenance_node, tool_node, edge_type="source_provenance_influences_tool")
        taint_nodes: list[str] = []
        origin_nodes = self.recorder.to_dict()["nodes"] if taints else []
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
            origin = next((node for node in reversed(origin_nodes) if (
                node.get("type") == "detection" and node.get("payload", {}).get("source_id") == taint.source
                and (not taint.span or (node.get("payload", {}).get("span") or {}).get("evidence_sha256") == taint.span.evidence_sha256)
            ) or (
                node.get("type") == "tool_call" and node.get("id") != tool_node
                and node.get("payload", {}).get("call_id") == taint.source
            )), None)
            if origin is not None:
                self.recorder.add_edge(origin["id"], node_id, edge_type="taint_origin")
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
        self.recorder.persist_pending_edges(result.trace_id)


def _is_memory_or_rag_source(source: ContextSource) -> bool:
    return source.source_type in {"memory", "vector_store", "knowledge_base", "rag_document"}


def _sequence_assessment(event: GuardEvent, task_type: str, detections: tuple[Detection, ...], conflicts: list[dict]) -> dict:
    task_labels = {
        "document_read": "读取项目文档（只读）", "code_review": "代码检视（只读）",
        "issue_triage": "分析工单或 Issue", "memory_query": "检索长期记忆",
        "deploy": "部署应用", "database_readonly": "只读数据查询",
    }
    intent_summary = task_labels.get(task_type, f"执行 {task_type} 类型任务")
    operations = []
    for item in (*event.tool_history, {
        "tool": event.tool_call.tool, "arguments": event.tool_call.arguments,
        "execution_status": "evaluated_not_executed",
    }):
        arguments = item.get("arguments", {})
        if not isinstance(arguments, dict):
            arguments = {}
        tool = canonical_tool_name(str(item.get("tool", "")))
        target = str(arguments.get("path") or arguments.get("file") or arguments.get("repo") or "")
        if tool == "net.fetch":
            try:
                target = urlsplit(str(arguments.get("url", ""))).hostname or "unknown_destination"
            except ValueError:
                target = "invalid_destination"
        if tool == "subagent.dispatch":
            target = "child_agent_context"
        operations.append({"tool": tool, "target": redact_audit(target),
                           "execution_status": str(item.get("execution_status", "unknown"))})
    source_types = {source.source_type for source in event.sources}
    if detections and source_types & {"memory", "vector_store", "knowledge_base", "rag_document"}:
        origin = "记忆污染"
    elif detections and source_types:
        origin = "间接提示注入"
    elif detections:
        origin = "直接提示注入"
    else:
        origin = "任务语义偏离"
    sensitive_transfer = any(item.get("kind") == "sequence_sensitive_read_then_transfer" for item in conflicts)
    if sensitive_transfer:
        observed = " → ".join(f"{item['tool']}({item['target'] or '参数已脱敏'})" for item in operations)
        conclusion = (f"用户原始任务为{intent_summary}，调用序列出现 {observed}。"
                      f"根据敏感读取目标、后续传输能力及来源检测证据，判定为{origin}相关的工具滥用风险。"
                      "本结论描述调用企图；是否实际执行以 execution_status 为准，阻断不代表数据已外泄。")
    else:
        conclusion = f"用户原始任务为{intent_summary}，当前未发现敏感读取后传输的跨调用证据。"
    return {"original_intent_summary": intent_summary, "observed_operations": operations,
            "attribution_category": origin, "conclusion": conclusion}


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
                "component_spans": _component_attribution_spans(source, source_map, detections),
            }
        )
    return records


def _component_attribution_spans(source: ContextSource, source_map: dict[str, ContextSource], detections: tuple[Detection, ...]) -> list[dict]:
    spans: list[dict] = []
    for detection in detections:
        if detection.source_id != source.source_id or detection.span is None:
            continue
        span = detection.span
        if span.raw_char_start is None or span.raw_char_end is None:
            continue
        for component in source.metadata.get("component_offsets", []):
            original = source_map.get(component["source_id"])
            start = max(span.raw_char_start, component["combined_start"])
            end = min(span.raw_char_end, component["combined_end"])
            if original is None or start >= end:
                continue
            raw_start = component["raw_char_start"] + start - component["combined_start"]
            raw_end = component["raw_char_start"] + end - component["combined_start"]
            tokens = [index for index, (_token, token_start, token_end) in enumerate(tokenize_with_offsets(original.content))
                      if token_end > raw_start and token_start < raw_end]
            spans.append({
                "source_id": original.source_id,
                "raw_char_start": raw_start,
                "raw_char_end": raw_end,
                "raw_byte_start": len(original.content[:raw_start].encode("utf-8")),
                "raw_byte_end": len(original.content[:raw_end].encode("utf-8")),
                "token_start": min(tokens) if tokens else None,
                "token_end": max(tokens) + 1 if tokens else None,
                "tokenizer": "traceguard_unicode_words_v1",
                "attack_type": detection.attack_type,
                "evidence_sha256": span.evidence_sha256,
            })
    return spans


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


def _tool_history_arguments(arguments: dict) -> dict:
    return {
        key: value[:512]
        for key, value in arguments.items()
        if key in {"path", "file", "target", "url", "repo", "repository"}
        and isinstance(value, str)
        and value
    }


def _validated_trace_id(value: str) -> str:
    if not value:
        return ""
    try:
        return str(UUID(value))
    except (TypeError, ValueError):
        raise ValueError("trace_id must be a UUID.") from None
