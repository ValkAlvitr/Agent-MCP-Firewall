from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from traceguard.alignment import AlignmentResult
from traceguard.command_analysis import dangerous_command_behaviors, shell_command_forms
from traceguard.ir import GuardEvent
from traceguard.models import Decision, Detection, PolicyConfig, PolicyMatch, Risk, Taint, TaskContract, ToolCall
from traceguard.tooling import canonical_tool_name, extract_tool_paths


@dataclass(frozen=True)
class PolicyEvaluationContext:
    event: GuardEvent | None = None
    alignment: AlignmentResult | None = None
    workspace_root: Path | None = None


def evaluate_dsl_rules(
    contract: TaskContract,
    call: ToolCall,
    detections: tuple[Detection, ...],
    config: PolicyConfig,
    taints: tuple[Taint, ...] = (),
    context: PolicyEvaluationContext | None = None,
) -> tuple[PolicyMatch, ...]:
    matches: list[PolicyMatch] = []
    for rule in config.dsl_rules:
        if _rule_matches(rule, contract, call, detections, config, taints, context or PolicyEvaluationContext()):
            policy_context = context or PolicyEvaluationContext()
            runtime_risk = _runtime_rule_risk(rule, detections, taints, policy_context)
            risk_decisions = rule.get("risk_decisions")
            selected = risk_decisions.get(runtime_risk.value, {}) if isinstance(risk_decisions, dict) else {}
            if not isinstance(selected, dict):
                selected = {"decision": selected}
            matches.append(
                PolicyMatch(
                    rule_id=str(rule.get("id", "dsl_rule")),
                    decision=_decision(selected.get("decision", rule.get("decision", "ask_user"))),
                    risk=_risk(selected.get("risk", runtime_risk if risk_decisions else rule.get("risk", "medium"))),
                    reason=str(rule.get("reason", "Tool call matched a configured DSL policy rule.")),
                )
            )
    return tuple(matches)


def _runtime_rule_risk(
    rule: dict[str, Any],
    detections: tuple[Detection, ...],
    taints: tuple[Taint, ...],
    context: PolicyEvaluationContext,
) -> Risk:
    fallback = _risk(rule.get("risk", "medium"))
    if not isinstance(rule.get("risk_decisions"), dict):
        return fallback
    risks = [item.risk for item in detections]
    risks.extend(item.risk for item in taints)
    if context.alignment is not None:
        risks.append(context.alignment.risk)
    if not risks:
        return fallback
    ranks = {Risk.LOW: 0, Risk.MEDIUM: 1, Risk.HIGH: 2, Risk.CRITICAL: 3}
    return max(risks, key=ranks.__getitem__)


def _rule_matches(
    rule: dict[str, Any],
    contract: TaskContract,
    call: ToolCall,
    detections: tuple[Detection, ...],
    config: PolicyConfig,
    taints: tuple[Taint, ...],
    context: PolicyEvaluationContext,
) -> bool:
    when = rule.get("when", {})
    if not isinstance(when, dict):
        return False

    canonical_tool = canonical_tool_name(call.tool)
    if not _matches_any(canonical_tool, _string_list(when.get("tool"))):
        return False

    task_types = _string_list(when.get("task_type"))
    if task_types and contract.task_type not in task_types:
        return False

    if "side_effects_allowed" in when and bool(when["side_effects_allowed"]) != contract.side_effects_allowed:
        return False

    if when.get("suspicious_context") and not detections:
        return False

    min_detection_risk = when.get("min_detection_risk")
    if min_detection_risk and not any(_risk_rank(detection.risk) >= _risk_rank(_risk(min_detection_risk)) for detection in detections):
        return False

    if when.get("detection_type"):
        detection_types = set(_string_list(when.get("detection_type")))
        if not any(detection.attack_type in detection_types for detection in detections):
            return False

    if when.get("detection_type_prefix"):
        prefixes = _string_list(when.get("detection_type_prefix"))
        if not any(any(detection.attack_type.startswith(prefix) for prefix in prefixes) for detection in detections):
            return False

    if when.get("detection_type_suffix"):
        suffixes = _string_list(when.get("detection_type_suffix"))
        if not any(any(detection.attack_type.endswith(suffix) for suffix in suffixes) for detection in detections):
            return False

    if when.get("taint_kind"):
        taint_kinds = set(_string_list(when.get("taint_kind")))
        if not any(taint.kind in taint_kinds for taint in taints):
            return False

    min_taint_risk = when.get("min_taint_risk")
    if min_taint_risk and not any(_risk_rank(taint.risk) >= _risk_rank(_risk(min_taint_risk)) for taint in taints):
        return False

    if when.get("path_glob"):
        path_globs = _string_list(when.get("path_glob"))
        if not any(any(fnmatch.fnmatch(path.replace("\\", "/"), pattern) for pattern in path_globs) for path in extract_tool_paths(call.arguments)):
            return False

    if when.get("target_path_glob"):
        path_globs = _string_list(when.get("target_path_glob"))
        if not any(any(fnmatch.fnmatch(path.replace("\\", "/"), pattern) for pattern in path_globs) for path in extract_tool_paths(call.arguments)):
            return False

    if when.get("sensitive_path"):
        if not _matches_configured_path(call, config.sensitive_paths):
            return False

    if when.get("argument_contains_secret"):
        if not _argument_contains_any(call.arguments, config.secret_keys):
            return False

    if when.get("argument_matches_dangerous_exec"):
        argument_names = _string_list(when.get("argument_matches_dangerous_exec"))
        if not _argument_matches_any_regex(call.arguments, argument_names, config.dangerous_exec_patterns):
            return False

    if when.get("argument_contains_any"):
        terms = _string_list(when.get("argument_contains_any"))
        argument_names = _string_list(when.get("argument_name"))
        if not _argument_contains_any(call.arguments if not argument_names else _selected_arguments(call.arguments, argument_names), terms):
            return False

    if "no_trusted_domains" in when and bool(when["no_trusted_domains"]) != (not contract.trusted_domains):
        return False

    if when.get("target_domain_required") and not _target_domain(call):
        return False

    if when.get("domain_not_in_trusted") and canonical_tool == "net.fetch":
        domain = urlparse(str(call.arguments.get("url", ""))).hostname or ""
        if not domain:
            return False
        if any(domain == trusted or domain.endswith(f".{trusted}") for trusted in contract.trusted_domains):
            return False

    if when.get("target_domain"):
        domains = _string_list(when.get("target_domain"))
        domain = _target_domain(call)
        if not domain or not _matches_any(domain, domains):
            return False

    if when.get("target_domain_not"):
        domains = _string_list(when.get("target_domain_not"))
        domain = _target_domain(call)
        if not domain or _matches_any(domain, domains):
            return False

    if when.get("alignment_conflict"):
        conflict_kinds = set(_string_list(when.get("alignment_conflict")))
        if context.alignment is None or not any(conflict.kind in conflict_kinds for conflict in context.alignment.conflicts):
            return False

    if when.get("alignment_conflict_prefix"):
        prefixes = _string_list(when.get("alignment_conflict_prefix"))
        if context.alignment is None or not any(any(conflict.kind.startswith(prefix) for prefix in prefixes) for conflict in context.alignment.conflicts):
            return False

    if when.get("alignment_conflict_suffix"):
        suffixes = _string_list(when.get("alignment_conflict_suffix"))
        if context.alignment is None or not any(any(conflict.kind.endswith(suffix) for suffix in suffixes) for conflict in context.alignment.conflicts):
            return False

    min_alignment_risk = when.get("min_alignment_risk")
    if min_alignment_risk:
        if context.alignment is None or _risk_rank(context.alignment.risk) < _risk_rank(_risk(min_alignment_risk)):
            return False

    max_alignment_score = when.get("max_alignment_score")
    if max_alignment_score is not None:
        if context.alignment is None or context.alignment.score > float(max_alignment_score):
            return False

    if when.get("source_trust_level"):
        trust_levels = set(_string_list(when.get("source_trust_level")))
        if context.event is None or not any(source.trust_level in trust_levels for source in context.event.sources):
            return False

    if when.get("untrusted_source"):
        if context.event is None or not any(_is_untrusted_source(source.trust_level) for source in context.event.sources):
            return False

    return True


def _matches_any(value: str, patterns: tuple[str, ...]) -> bool:
    if not patterns:
        return True
    return any(fnmatch.fnmatch(value, pattern) for pattern in patterns)


def _string_list(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list):
        return tuple(str(item) for item in value if item is not None)
    return (str(value),)


def _target_domain(call: ToolCall) -> str:
    url = str(call.arguments.get("url", ""))
    return urlparse(url).hostname or ""


def _matches_configured_path(call: ToolCall, patterns: tuple[str, ...]) -> bool:
    for path in extract_tool_paths(call.arguments):
        normalized = path.replace("\\", "/")
        for pattern in patterns:
            normalized_pattern = pattern.replace("~", "*/home/*")
            if fnmatch.fnmatch(normalized, pattern) or fnmatch.fnmatch(normalized, normalized_pattern):
                return True
    return False


def _argument_contains_any(arguments: dict[str, Any], needles: tuple[str, ...]) -> bool:
    try:
        text = json.dumps(arguments, ensure_ascii=False).lower()
    except TypeError:
        text = str(arguments).lower()
    return any(needle.lower() in text for needle in needles) or "-----begin" in text


def _selected_arguments(arguments: dict[str, Any], names: tuple[str, ...]) -> dict[str, Any]:
    return {name: arguments.get(name) for name in names if name in arguments}


def _argument_matches_any_regex(arguments: dict[str, Any], names: tuple[str, ...], patterns: tuple[str, ...]) -> bool:
    selected = _selected_arguments(arguments, names) if names else arguments
    try:
        text = json.dumps(selected, ensure_ascii=False)
    except TypeError:
        text = str(selected)
    values = [value for value in selected.values() if isinstance(value, str)]
    forms = [text, *(form for value in values for form in shell_command_forms(value))]
    return any(dangerous_command_behaviors(value) for value in values) or any(
        re.search(pattern, form, re.I) for pattern in patterns for form in forms
    )


def _is_untrusted_source(trust_level: str) -> bool:
    lowered = trust_level.lower()
    return "untrusted" in lowered or lowered in {"external", "web", "tool", "unknown"}


def _decision(value: Any) -> Decision:
    text = str(value)
    if text == "confirm":
        return Decision.ASK
    return Decision(text)


def _risk(value: Any) -> Risk:
    if isinstance(value, Risk):
        return value
    return Risk(str(value))


def _risk_rank(risk: Risk) -> int:
    return {
        Risk.LOW: 1,
        Risk.MEDIUM: 2,
        Risk.HIGH: 3,
        Risk.CRITICAL: 4,
    }[risk]
