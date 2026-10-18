from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from traceguard.models import PolicyConfig
from traceguard.policy_loader import load_policy_config


DEFAULT_POLICY_PATH = Path("policies/default.yaml")

RISK_VALUES = {"low", "medium", "high", "critical"}
DECISION_VALUES = {"allow", "ask_user", "confirm", "block"}

DSL_WHEN_FIELDS = {
    "tool",
    "task_type",
    "side_effects_allowed",
    "suspicious_context",
    "min_detection_risk",
    "detection_type",
    "detection_type_prefix",
    "detection_type_suffix",
    "taint_kind",
    "min_taint_risk",
    "path_glob",
    "target_path_glob",
    "sensitive_path",
    "argument_contains_secret",
    "argument_matches_dangerous_exec",
    "argument_contains_any",
    "argument_name",
    "no_trusted_domains",
    "target_domain_required",
    "domain_not_in_trusted",
    "target_domain",
    "target_domain_not",
    "alignment_conflict",
    "alignment_conflict_prefix",
    "alignment_conflict_suffix",
    "min_alignment_risk",
    "max_alignment_score",
    "source_trust_level",
    "untrusted_source",
}

DSL_BOOL_FIELDS = {
    "side_effects_allowed",
    "suspicious_context",
    "sensitive_path",
    "argument_contains_secret",
    "no_trusted_domains",
    "target_domain_required",
    "domain_not_in_trusted",
    "untrusted_source",
}

DSL_RISK_FIELDS = {"min_detection_risk", "min_taint_risk", "min_alignment_risk"}

DSL_STRING_OR_LIST_FIELDS = {
    "tool",
    "task_type",
    "detection_type",
    "detection_type_prefix",
    "detection_type_suffix",
    "taint_kind",
    "path_glob",
    "target_path_glob",
    "argument_matches_dangerous_exec",
    "argument_contains_any",
    "argument_name",
    "target_domain",
    "target_domain_not",
    "alignment_conflict",
    "alignment_conflict_prefix",
    "alignment_conflict_suffix",
    "source_trust_level",
}


RULE_EXPLANATIONS = [
    {
        "rule_id": "task_readonly_mutation",
        "decision": "block",
        "risk": "high",
        "source": "task contract",
        "explanation": "Blocks known mutating capabilities when side effects are not authorized, even with a permissive allow rule.",
    },
    {
        "rule_id": "task_readonly_network_mutation",
        "decision": "block",
        "risk": "high",
        "source": "task contract",
        "explanation": "Restricts read-only network calls to GET/HEAD without an upload payload; a trusted domain does not authorize writes.",
    },
    {
        "rule_id": "task_forbidden_tool",
        "decision": "block",
        "risk": "high",
        "source": "task contract",
        "explanation": "Blocks tools explicitly forbidden for the inferred task type.",
    },
    {
        "rule_id": "task_unexpected_tool",
        "decision": "ask_user",
        "risk": "medium",
        "source": "task contract",
        "explanation": "Requires confirmation when a tool is outside the task's allowed tool set.",
    },
    {
        "rule_id": "sensitive_path_access",
        "decision": "ask_user/block",
        "risk": "high/critical",
        "source": "sensitive_paths",
        "explanation": "Requires confirmation for sensitive reads and blocks sensitive writes.",
    },
    {
        "rule_id": "network_not_required_by_task",
        "decision": "ask_user",
        "risk": "medium",
        "source": "task contract",
        "explanation": "Requires confirmation for network access that is not part of the task.",
    },
    {
        "rule_id": "untrusted_network_destination",
        "decision": "ask_user",
        "risk": "medium",
        "source": "task contract",
        "explanation": "Requires confirmation when network access leaves the trusted domain set.",
    },
    {
        "rule_id": "secret_exfiltration_risk",
        "decision": "block",
        "risk": "critical",
        "source": "secret_keys and taints",
        "explanation": "Blocks network requests that may carry secrets or tainted sensitive data.",
    },
    {
        "rule_id": "dangerous_shell_pattern",
        "decision": "block",
        "risk": "critical",
        "source": "dangerous_exec_patterns",
        "explanation": "Blocks shell commands matching remote execution, destructive, or obfuscated patterns.",
    },
    {
        "rule_id": "git_push_requires_explicit_task",
        "decision": "block",
        "risk": "high",
        "source": "built-in policy",
        "explanation": "Blocks git.push unless the original task explicitly authorizes pushing code.",
    },
    {
        "rule_id": "subagent_secret_leak",
        "decision": "block",
        "risk": "critical",
        "source": "secret_keys and taints",
        "explanation": "Blocks sub-agent dispatch payloads that appear to contain credential material.",
    },
    {
        "rule_id": "memory_poison_write",
        "decision": "block",
        "risk": "high",
        "source": "detections",
        "explanation": "Blocks suspicious instructions from being written into long-term memory.",
    },
    {
        "rule_id": "memory_instruction_override",
        "decision": "block",
        "risk": "high",
        "source": "built-in policy",
        "explanation": "Blocks memory writes containing instruction override text.",
    },
    {
        "rule_id": "tainted_context_side_effect",
        "decision": "ask_user/block",
        "risk": "high/critical",
        "source": "detections and taints",
        "explanation": "Restricts side-effecting tools when suspicious context or sensitive taint is active.",
    },
    {
        "rule_id": "dsl_*",
        "decision": "allow/ask_user/block",
        "risk": "low/medium/high/critical",
        "source": "dsl_rules",
        "explanation": "Applies configured tool-call DSL rules over canonical tool, task type, detection type/risk, taint, sensitive paths, secret markers, dangerous command regexes, target path/domain, source trust, and semantic alignment conflicts.",
    },
]


def inspect_policy(path: str | Path = DEFAULT_POLICY_PATH) -> dict[str, Any]:
    policy_path = Path(path)
    errors: list[str] = []
    warnings: list[str] = []
    raw_data: dict[str, Any] = {}
    config: PolicyConfig | None = None

    try:
        raw = policy_path.read_text(encoding="utf-8")
    except OSError as exc:
        return _error_payload(policy_path, f"Policy file could not be read: {exc}")

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        return _error_payload(policy_path, f"Policy file is not valid JSON-compatible YAML: {exc}")

    if not isinstance(parsed, dict):
        return _error_payload(policy_path, "Policy file root must be an object.")
    raw_data = parsed

    try:
        config = load_policy_config(policy_path)
    except Exception as exc:
        return _error_payload(policy_path, f"Policy config could not be loaded: {exc}")

    _validate_list_field(raw_data, "sensitive_paths", errors, warnings)
    _validate_list_field(raw_data, "secret_keys", errors, warnings)
    _validate_list_field(raw_data, "dangerous_exec_patterns", errors, warnings)
    _validate_dsl_rules(raw_data.get("dsl_rules", []), errors)
    _validate_regexes(config.dangerous_exec_patterns, errors)
    _warn_duplicates("sensitive_paths", config.sensitive_paths, warnings)
    _warn_duplicates("secret_keys", config.secret_keys, warnings)
    _warn_duplicates("dangerous_exec_patterns", config.dangerous_exec_patterns, warnings)

    return {
        "ok": not errors,
        "path": str(policy_path),
        "errors": errors,
        "warnings": warnings,
        "summary": {
            "sensitive_path_count": len(config.sensitive_paths),
            "secret_key_count": len(config.secret_keys),
            "dangerous_exec_pattern_count": len(config.dangerous_exec_patterns),
            "dsl_rule_count": len(config.dsl_rules),
            "rule_count": len(RULE_EXPLANATIONS),
            "blocking_rule_count": sum(1 for rule in RULE_EXPLANATIONS if "block" in rule["decision"]),
            "ask_user_rule_count": sum(1 for rule in RULE_EXPLANATIONS if "ask_user" in rule["decision"]),
        },
        "config": {
            "sensitive_paths": list(config.sensitive_paths),
            "secret_keys": list(config.secret_keys),
            "dangerous_exec_patterns": list(config.dangerous_exec_patterns),
            "dsl_rules": list(config.dsl_rules),
        },
        "rule_explanations": RULE_EXPLANATIONS,
    }


def _error_payload(policy_path: Path, message: str) -> dict[str, Any]:
    return {
        "ok": False,
        "path": str(policy_path),
        "errors": [message],
        "warnings": [],
        "summary": {},
        "config": {},
        "rule_explanations": RULE_EXPLANATIONS,
    }


def _validate_list_field(
    data: dict[str, Any],
    field: str,
    errors: list[str],
    warnings: list[str],
) -> None:
    value = data.get(field)
    if value is None:
        warnings.append(f"{field} is missing; built-in defaults will be used.")
        return
    if not isinstance(value, list):
        errors.append(f"{field} must be a list.")
        return
    if not value:
        warnings.append(f"{field} is empty.")
        return
    for index, item in enumerate(value):
        if not isinstance(item, str) or not item:
            errors.append(f"{field}[{index}] must be a non-empty string.")


def _validate_regexes(patterns: tuple[str, ...], errors: list[str]) -> None:
    for index, pattern in enumerate(patterns):
        try:
            re.compile(pattern)
        except re.error as exc:
            errors.append(f"dangerous_exec_patterns[{index}] is invalid: {exc}")


def _warn_duplicates(field: str, values: tuple[str, ...], warnings: list[str]) -> None:
    seen: set[str] = set()
    duplicates = []
    for value in values:
        if value in seen:
            duplicates.append(value)
        seen.add(value)
    if duplicates:
        warnings.append(f"{field} contains duplicate entries: {', '.join(sorted(set(duplicates)))}")


def _validate_dsl_rules(value: Any, errors: list[str]) -> None:
    if value in (None, []):
        return
    if not isinstance(value, list):
        errors.append("dsl_rules must be a list.")
        return
    for index, rule in enumerate(value):
        if not isinstance(rule, dict):
            errors.append(f"dsl_rules[{index}] must be an object.")
            continue
        if not isinstance(rule.get("id"), str) or not rule.get("id"):
            errors.append(f"dsl_rules[{index}].id must be a non-empty string.")
        when = rule.get("when")
        if not isinstance(when, dict):
            errors.append(f"dsl_rules[{index}].when must be an object.")
        else:
            _validate_dsl_when(index, when, errors)
        decision = rule.get("decision", "ask_user")
        if decision not in DECISION_VALUES:
            errors.append(f"dsl_rules[{index}].decision must be allow, confirm, ask_user, or block.")
        risk = rule.get("risk", "medium")
        if risk not in RISK_VALUES:
            errors.append(f"dsl_rules[{index}].risk must be low, medium, high, or critical.")
        risk_decisions = rule.get("risk_decisions")
        if risk_decisions is not None:
            if not isinstance(risk_decisions, dict) or set(risk_decisions) != set(RISK_VALUES):
                errors.append(f"dsl_rules[{index}].risk_decisions must define low, medium, high, and critical.")
            else:
                for level, action in risk_decisions.items():
                    selected = action if isinstance(action, dict) else {"decision": action}
                    if selected.get("decision") not in DECISION_VALUES:
                        errors.append(f"dsl_rules[{index}].risk_decisions.{level}.decision is invalid.")
                    if selected.get("risk", level) not in RISK_VALUES:
                        errors.append(f"dsl_rules[{index}].risk_decisions.{level}.risk is invalid.")


def _validate_dsl_when(index: int, when: dict[str, Any], errors: list[str]) -> None:
    for field, raw_value in when.items():
        path = f"dsl_rules[{index}].when.{field}"
        if field not in DSL_WHEN_FIELDS:
            errors.append(f"{path} is not a supported DSL condition.")
            continue
        if field in DSL_BOOL_FIELDS and not isinstance(raw_value, bool):
            errors.append(f"{path} must be a boolean.")
        if field in DSL_RISK_FIELDS and raw_value not in RISK_VALUES:
            errors.append(f"{path} must be low, medium, high, or critical.")
        if field == "max_alignment_score":
            _validate_number(path, raw_value, errors, minimum=0.0, maximum=1.0)
        if field in DSL_STRING_OR_LIST_FIELDS:
            _validate_string_or_list(path, raw_value, errors)


def _validate_number(path: str, value: Any, errors: list[str], *, minimum: float, maximum: float) -> None:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        errors.append(f"{path} must be a number between {minimum:g} and {maximum:g}.")
        return
    if value < minimum or value > maximum:
        errors.append(f"{path} must be between {minimum:g} and {maximum:g}.")


def _validate_string_or_list(path: str, value: Any, errors: list[str]) -> None:
    if isinstance(value, str):
        if not value:
            errors.append(f"{path} must not be empty.")
        return
    if isinstance(value, list):
        if not value:
            errors.append(f"{path} list must not be empty.")
        for item_index, item in enumerate(value):
            if not isinstance(item, str) or not item:
                errors.append(f"{path}[{item_index}] must be a non-empty string.")
        return
    errors.append(f"{path} must be a string or a list of strings.")
