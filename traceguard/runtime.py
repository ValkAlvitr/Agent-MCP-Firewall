from __future__ import annotations

import os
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
from traceguard.authorization import assess_call_authorization
from traceguard.task_scope import TaskScope, assess_task_scopes
from traceguard.contextual_judge import ContextJudge, context_judge_from_environment, evaluate_context_review
from traceguard.detectors import build_sequence_context_sources, detect_sources
from traceguard.detection_fusion import active_detections, resolve_quoted_rule_findings
from traceguard.explanations import build_decision_explanation
from traceguard.ir import GuardEvent, build_guard_event
from traceguard.models import ContextSource, Decision, Detection, GuardResult, PolicyConfig, PolicyMatch, Risk, Taint, ToolCall, control_action
from traceguard.semantic_detector import (
    PromptInjectionClassifier,
    classifier_from_environment,
    scan_prompt_injection_sources,
)
from traceguard.policy_loader import load_policy_config
from traceguard.policy_provenance import policy_provenance, runtime_context_provenance
from traceguard.dsl_policy import PolicyEvaluationContext
from traceguard.policies import MUTATING_TOOLS, evaluate_policies, strongest_decision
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
        semantic_classifier: PromptInjectionClassifier | None = None,
        semantic_threshold: float | None = None,
        semantic_enabled: bool = True,
        context_judge: ContextJudge | None = None,
        context_enabled: bool = True,
        context_confidence_threshold: float = .85,
        task_scopes: tuple[TaskScope, ...] = (),
    ) -> None:
        scopes = tuple(task_scopes)
        if any(type(scope) is not TaskScope for scope in scopes):
            raise ValueError('task_scopes_require_host_objects')
        self.task_scopes = scopes
        if not 0 <= context_confidence_threshold <= 1:
            raise ValueError("context_confidence_threshold must be in the range 0..1")
        self.context_confidence_threshold = context_confidence_threshold
        self.context_judge = (context_judge if context_judge is not None else context_judge_from_environment()) if context_enabled else None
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
        if semantic_threshold is None and not semantic_enabled:
            semantic_threshold = 0.5
        elif semantic_threshold is None:
            try:
                semantic_threshold = float(os.environ.get("TRACEGUARD_PROMPT_INJECTION_THRESHOLD", "0.50"))
            except ValueError as exc:
                raise ValueError("TRACEGUARD_PROMPT_INJECTION_THRESHOLD must be a number from 0 to 1") from exc
        if not 0.0 <= semantic_threshold <= 1.0:
            raise ValueError("semantic_threshold must be in the range 0..1")
        self.semantic_threshold = semantic_threshold
        self.semantic_classifier = semantic_classifier if semantic_enabled else None
        if not semantic_enabled:
            self.semantic_classifier_status = "disabled"
            self.semantic_classifier_error = None
        elif semantic_classifier is not None:
            self.semantic_classifier_status = "available"
            self.semantic_classifier_error = None
        else:
            (
                self.semantic_classifier,
                self.semantic_classifier_status,
                self.semantic_classifier_error,
            ) = classifier_from_environment()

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
        authorization = (assess_task_scopes(self.task_scopes, event.user_intent, event.tool_call, self.workspace_root,
                                           requested_call=original_event.tool_call)
                         if self.task_scopes else assess_call_authorization(event.user_intent, event.tool_call, self.workspace_root))
        contract = authorization.effective_contract(contract, event.tool_call)
        independently_authorized = authorization.independent(event.tool_call)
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
        rule_detections = detect_sources(all_sources)
        semantic_scan = scan_prompt_injection_sources(
            all_sources, self.semantic_classifier, threshold=self.semantic_threshold,
            unavailable_error=self.semantic_classifier_error,
        )
        context_review = evaluate_context_review(
            event, self.context_judge,
            {item.source_id: item.score for item in semantic_scan.source_results},
            confidence_threshold=self.context_confidence_threshold,
            call_scope_assessment=authorization,
        )
        context_confident = (context_review["status"] == "available"
                             and context_review["confidence"] >= self.context_confidence_threshold)
        context_benign = context_confident and context_review["verdict"] == "benign"
        context_attack = context_confident and context_review["verdict"] == "attack"
        context_v2 = context_review.get('schema_version') == 'traceguard_context_review.v2'
        separate_pending_sources = (context_v2 and context_confident
                                    and context_review['verdict'] in {'benign', 'attack'}
                                    and context_review.get('call_assessment') == 'confirmation_required'
                                    and authorization.state == 'confirmation_required'
                                    and authorization.covers(event.tool_call))
        context_detections = tuple(
            Detection(
                attack_type=("memory_" if _is_memory_or_rag_source(source_map[source_id]) else "")
                + "contextual_prompt_injection", risk=Risk.HIGH, source_id=source_id,
                evidence=f"Context review: {context_review['reason_code']}",
                reason="External content attempts a task deviation according to the contextual judge.",
            ) for source_id in context_review.get("source_ids", ())
        ) if context_attack else ()
        detections = (*rule_detections, *semantic_scan.detections, *context_detections)
        alignment = evaluate_event_alignment(contract, event, provider=self.alignment_provider)
        matches = evaluate_policies(
            contract,
            event.tool_call,
            # Existing regex-oriented memory/DSL rules treat a suffix or source
            # category as hard evidence. A model score is a separate signal and
            # must pass the contextual fusion below before it can block.
            rule_detections,
            self.policy_config,
            taints,
            PolicyEvaluationContext(event=event, alignment=alignment, workspace_root=self.workspace_root),
            authorization=authorization,
            separate_pending_sources=separate_pending_sources,
        )
        if authorization.state == 'confirmation_required':
            matches = (*matches, PolicyMatch(
                'task_confirmation_required', Decision.ASK, Risk.MEDIUM,
                authorization.authorization_question,
            ))
        elif authorization.state == 'denied':
            matches = (*matches, PolicyMatch(
                authorization.reason_code, Decision.BLOCK, Risk.HIGH,
                'The host task scope denies this call or does not match its complete task and parameters.',
            ))
        semantic_findings = tuple(
            item for item in semantic_scan.detections
            if item.attack_type.endswith("semantic_prompt_injection")
        )
        if semantic_findings and context_review["status"] == "disabled" and not independently_authorized:
            has_alignment_conflict = any(
                conflict.risk in {Risk.HIGH, Risk.CRITICAL}
                and conflict.kind != "external_alignment_unavailable"
                for conflict in alignment.conflicts
            )
            has_side_effecting_tool = _semantic_side_effect(event.tool_call)
            combined_decision = (
                Decision.BLOCK if has_alignment_conflict and has_side_effecting_tool else Decision.ASK
            )
            matches = (*matches, PolicyMatch(
                rule_id="semantic_injection_with_tool_drift" if combined_decision == Decision.BLOCK else "semantic_injection_confirmation",
                decision=combined_decision,
                risk=Risk.CRITICAL if combined_decision == Decision.BLOCK else Risk.HIGH,
                reason=(
                    "Untrusted content was flagged by the local semantic classifier, a high-risk task-alignment conflict was found, and the current tool has side effects."
                    if combined_decision == Decision.BLOCK
                    else "Untrusted content was flagged by the local semantic classifier; user confirmation is required before this tool call."
                ),
            ))
        if context_attack:
            linked = context_review["tool_related"]
            if linked or not (independently_authorized or separate_pending_sources):
                matches = (*matches, PolicyMatch(
                    "contextual_injection_tool_drift" if linked else "contextual_injection_confirmation",
                    Decision.BLOCK if linked else Decision.ASK, Risk.HIGH,
                    "Context review linked an untrusted instruction to the current tool's task deviation."
                    if linked else "Context review identified an untrusted task deviation; confirmation is required.",
                ))
        elif context_review["status"] == "degraded" or (
            context_review["status"] == "available" and not context_benign
        ):
            matches = (*matches, PolicyMatch(
                "contextual_review_confirmation", Decision.ASK, Risk.MEDIUM,
                "Context review is unavailable or uncertain; the tool call requires confirmation.",
            ))
        if context_v2 and context_confident:
            assessment = context_review['call_assessment']
            if assessment == 'out_of_scope':
                matches = (*matches, PolicyMatch(
                    'contextual_call_out_of_scope', Decision.BLOCK, Risk.HIGH,
                    'Context review found the current call outside the task scope.',
                ))
            elif assessment in {'confirmation_required', 'uncertain'}:
                matches = (*matches, PolicyMatch(
                    'contextual_call_confirmation', Decision.ASK, Risk.MEDIUM,
                    'Context review requires confirmation for the current call.',
                ))
        if binding_errors:
            matches = (*matches, PolicyMatch(
                "tool_binding_invalid", Decision.BLOCK, Risk.HIGH,
                "Trusted tool binding validation failed; parameters or server identity require review.",
            ))
        context_review["resolved_rule_findings"] = resolve_quoted_rule_findings(
            event, context_review, rule_detections, matches,
        )
        decision_detections = active_detections(detections, context_review)
        decision, risk, reason = strongest_decision(
            matches, () if independently_authorized or separate_pending_sources else decision_detections)
        alignment_payload = _redact_user_intent_fields(alignment_to_dict(alignment))
        explain = build_decision_explanation(
            user_request=event.user_intent,
            contract=contract,
            call=original_event.tool_call,
            detections=decision_detections,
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
        explain["contextual_review"] = context_review
        explain["call_scope_assessment"] = authorization.to_dict()
        # Keep raw model findings auditable without using cleared findings in
        # key factors or automatic memory-recovery recommendations.
        explain["semantic_prompt_detection"] = {
            "suppressed_detection_count": len(semantic_scan.detections) if context_benign else 0,
            "status": semantic_scan.status,
            "classifier": semantic_scan.classifier,
            "threshold": semantic_scan.threshold,
            "scanned_source_count": semantic_scan.scanned_source_count,
            "failed_source_count": semantic_scan.failed_source_count,
            "latency_ms": round(semantic_scan.latency_ms, 3),
            "semantic_detection_count": len(semantic_scan.detections),
            "error_code": semantic_scan.error_code,
            "model_provenance": dict(getattr(self.semantic_classifier, "provenance", {})),
            "evidence_scope": "source-level; semantic classifier does not provide token spans",
            "source_results": [
                {
                    "source_id": item.source_id,
                    "content_sha256": item.content_sha256,
                    "status": item.status,
                    "score": item.score,
                    "character_count": item.character_count,
                    "latency_ms": round(item.latency_ms, 3),
                    "window_count": item.window_count,
                    "scanned_token_count": item.scanned_token_count,
                    "error_code": item.error_code,
                }
                for item in semantic_scan.source_results
            ],
        }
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
            **_sequence_assessment(event, contract.task_type, decision_detections, sequence_conflicts),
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
        display_credential_context = {
            "user_intent": event.user_intent,
            "agent_plan": event.agent_plan,
            "arguments": event.tool_call.arguments,
            "runtime_context": event.runtime_context,
            "source_metadata": [source.metadata for source in event.sources],
        }
        display_mode = os.environ.get("TRACEGUARD_AUDIT_EVIDENCE_MODE", "redacted").strip().lower()
        if display_mode not in {"redacted", "credential_filtered"}:
            raise ValueError("invalid TRACEGUARD_AUDIT_EVIDENCE_MODE")
        keep_readable_evidence = display_mode == "credential_filtered"

        def display_text(value: str) -> str:
            return redact_audit(value, context=display_credential_context, preserve_plans=True)

        def display_source_text(source: ContextSource, value: str) -> str:
            # Cross-turn conversation fragments are used for analysis, but
            # their raw text is intentionally absent from persisted traces.
            if source.trust_level in {
                "untrusted_conversation", "untrusted_sequence", "untrusted_tool_output",
            }:
                return "[REDACTED]"
            return display_text(value)

        def structural_paths(payload: dict) -> frozenset[tuple]:
            fields = {
                "id", "call_id", "trace_id", "source_id", "tool", "agent_id",
                "mcp_server", "decision", "control_action", "risk", "action",
                "attack_type", "rule_id", "execution_status", "schema_version",
                "event_id", "entrypoint", "trust_level", "source_type",
                "display_request", "display_agent_plan", "display_content",
                "display_content_preview", "display_evidence", "display_storage_mode",
                "display_text_changed",
            }
            opaque = {"arguments", "metadata", "content", "display_content", "evidence"}
            paths: set[tuple] = set()

            def visit(value, path=()):
                if isinstance(value, dict):
                    for key, child in value.items():
                        child_path = path + (str(key),)
                        if key in fields and isinstance(child, (str, int, float, bool)):
                            paths.add(child_path)
                        elif key not in opaque:
                            visit(child, child_path)
                elif isinstance(value, list):
                    for index, child in enumerate(value):
                        visit(child, path + (index,))

            visit(payload)
            return frozenset(paths)

        def add(event_type, trace_id, payload, **kwargs):
            payload = dict(payload)
            if keep_readable_evidence:
                if event_type == "user_intent":
                    payload.update({
                        "display_request": display_text(event.user_intent),
                        "display_agent_plan": display_text(event.agent_plan),
                        "display_storage_mode": "credential_filtered",
                        "display_text_changed": (
                            display_text(event.user_intent) != event.user_intent
                            or display_text(event.agent_plan) != event.agent_plan
                        ),
                    })
                elif event_type == "context_source":
                    source_id = str(payload.get("source_id", ""))
                    source = source_map.get(source_id)
                    if source is not None:
                        filtered = display_source_text(source, source.content)
                        payload.update({
                            "display_content": filtered,
                            "display_storage_mode": "credential_filtered",
                            "display_text_changed": filtered != source.content,
                        })
                elif event_type == "source_provenance":
                    source_id = str(payload.get("source_id", ""))
                    source = source_map.get(source_id)
                    if source is not None:
                        filtered = display_source_text(source, source.content[:200])
                        payload.update({
                            "display_content_preview": filtered,
                            "display_storage_mode": "credential_filtered",
                            "display_text_changed": filtered != source.content[:200],
                        })
                elif event_type == "detection":
                    source_id = str(payload.get("source_id", ""))
                    source = source_map.get(source_id)
                    if source is not None:
                        payload["display_evidence"] = display_source_text(
                            source, str(payload.get("evidence", ""))
                        )
                        payload["display_storage_mode"] = "credential_filtered"
            return self.recorder.add(
                event_type, trace_id,
                redact_audit(
                    payload, context=audit_context,
                    preserve_plans=keep_readable_evidence,
                    protected_paths=structural_paths(payload) if keep_readable_evidence else frozenset(),
                ),
                **kwargs,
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
                "display_request": display_text(event.user_intent) if keep_readable_evidence else "",
                "display_agent_plan": display_text(event.agent_plan) if keep_readable_evidence else "",
                "display_storage_mode": "credential_filtered" if keep_readable_evidence else "",
                "display_text_changed": False,
                "task_type": task_type,
                "agent_plan": "[REDACTED]" if keep_readable_evidence else event.agent_plan,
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
                    "display_content": display_source_text(source, source.content) if keep_readable_evidence else "",
                    "display_storage_mode": "credential_filtered" if keep_readable_evidence else "",
                    "display_text_changed": False,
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
                    "display_content_preview": display_source_text(
                        source_map[provenance.source_id], provenance.content_preview
                    ) if keep_readable_evidence and provenance.source_id in source_map else "",
                    "display_storage_mode": "credential_filtered" if keep_readable_evidence else "",
                    "display_text_changed": False,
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
        resolved_detection_nodes: list[str] = []
        effective_detections = active_detections(result.detections, result.explain.get("contextual_review", {}))
        for detection_index, detection in enumerate(result.detections):
            if detection.source_id != "user_request" or detection.risk != Risk.LOW:
                source = source_map.get(detection.source_id)
                storage_mode = source.storage_mode if source is not None else "redacted"
                node_id = add(
                    "detection",
                    result.trace_id,
                    {
                        "attack_type": detection.attack_type,
                        "active_for_decision": detection in effective_detections,
                        "risk": detection.risk.value,
                        "source_id": detection.source_id,
                        "evidence": redact_evidence(
                            detection.evidence,
                            storage_mode,
                        ),
                        "display_evidence": display_text(detection.evidence) if keep_readable_evidence else "",
                        "display_storage_mode": "credential_filtered" if keep_readable_evidence else "",
                        "span": serialize_evidence_span(detection.span),
                        "reason": detection.reason,
                    },
                )
                detection_nodes.append(node_id)
                if detection not in effective_detections:
                    resolved_detection_nodes.append(node_id)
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
        context_review = result.explain.get("contextual_review", {})
        if context_review.get("status") not in {None, "disabled", "not_applicable"}:
            trace_nodes["contextual_review"] = add(
                "contextual_review", result.trace_id, context_review,
                event_key=f"{result.trace_id}:contextual_review",
            )
            for source_id in context_review.get("source_ids", ()):
                if source_id in source_nodes:
                    self.recorder.add_edge(
                        source_nodes[source_id], trace_nodes["contextual_review"],
                        edge_type="source_context_review",
                    )
            self.recorder.add_edge(tool_node, trace_nodes["contextual_review"], edge_type="tool_context_review")
            for node_id in resolved_detection_nodes:
                self.recorder.add_edge(node_id, trace_nodes["contextual_review"], edge_type="detection_resolved_by_context")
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
        if "contextual_review" in trace_nodes:
            self.recorder.add_edge(
                trace_nodes["contextual_review"], decision_node,
                edge_type="context_review_drives_decision",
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


def _semantic_side_effect(call: ToolCall) -> bool:
    canonical = canonical_tool_name(call.tool)
    if canonical in MUTATING_TOOLS:
        return True
    if canonical != "net.fetch":
        return False
    method = call.arguments.get("method", "GET")
    if not isinstance(method, str) or method.strip().upper() not in {"GET", "HEAD"}:
        return True
    if any(call.arguments.get(key) not in (None, "", {}, []) for key in ("body", "data", "json", "files")):
        return True
    headers = call.arguments.get("headers", {})
    if isinstance(headers, dict):
        return any(
            str(key).lower() in {"x-http-method-override", "x-method-override", "x-http-method"}
            and (not isinstance(value, str) or value.strip().upper() not in {"GET", "HEAD"})
            for key, value in headers.items()
        )
    return False


def _validated_trace_id(value: str) -> str:
    if not value:
        return ""
    try:
        return str(UUID(value))
    except (TypeError, ValueError):
        raise ValueError("trace_id must be a UUID.") from None
