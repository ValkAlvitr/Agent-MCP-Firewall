from __future__ import annotations

import fnmatch
import json
import re
from pathlib import Path
from urllib.parse import urlparse

from traceguard.command_analysis import dangerous_command_behaviors, shell_command_forms
from traceguard.models import Decision, Detection, PolicyConfig, PolicyMatch, Risk, Taint, TaskContract, ToolCall
from traceguard.policy_loader import DEFAULT_POLICY
from traceguard.tooling import canonical_tool_name, extract_tool_paths
from traceguard.alignment import evaluate_semantic_alignment
from traceguard.dsl_policy import PolicyEvaluationContext, evaluate_dsl_rules
from traceguard.path_policy import evaluate_path_boundaries
from traceguard.authorization import CallAuthorization

RISK_ORDER = {
    Risk.LOW: 1,
    Risk.MEDIUM: 2,
    Risk.HIGH: 3,
    Risk.CRITICAL: 4,
}

# Network reads are handled separately: their method and payload determine
# whether they can fit a read-only contract. Unknown tools still require review.
MUTATING_TOOLS = frozenset({
    "fs.write", "exec", "git.push", "memory.write", "db.write",
    "github.issue.write", "github.pr.write", "subagent.dispatch",
})


def evaluate_policies(
    contract: TaskContract,
    call: ToolCall,
    detections: tuple[Detection, ...],
    config: PolicyConfig = DEFAULT_POLICY,
    taints: tuple[Taint, ...] = (),
    context: PolicyEvaluationContext | None = None,
    authorization: CallAuthorization | None = None,
    separate_pending_sources: bool = False,
) -> tuple[PolicyMatch, ...]:
    matches: list[PolicyMatch] = []
    matches.extend(evaluate_semantic_alignment(contract, call))
    matches.extend(_task_alignment_rules(contract, call))
    matches.extend(_readonly_rules(contract, call))
    matches.extend(evaluate_path_boundaries(contract, call, (context.workspace_root if context else None) or Path.cwd().resolve()))
    matches.extend(_generic_argument_security_rules(call))
    independent = authorization is not None and authorization.independent(call)
    source_independent = (independent or (separate_pending_sources and authorization is not None
                          and authorization.covers(call) and authorization.state == 'confirmation_required'))
    pending_push = (authorization is not None and authorization.covers(call)
                    and authorization.state == 'confirmation_required' and canonical_tool_name(call.tool) == 'git.push')
    matches.extend(_tool_specific_rules(contract, call, detections, config, taints, workspace_root=(context.workspace_root if context else None),
                                        source_independent=source_independent, pending_push=pending_push))
    matches.extend(_session_sensitive_transfer_rules(call, config, context))
    # A separately proven parameter scope removes an inferred dependency on
    # external instructions, not actual sensitive data or uninspected results.
    policy_taints = tuple(t for t in taints if t.kind != 'untrusted_instruction') if independent else taints
    matches.extend(_taint_rules(call, () if source_independent else detections, policy_taints))
    matches.extend(evaluate_dsl_rules(contract, call, detections, config, taints, context))
    return tuple(matches)


def _session_sensitive_transfer_rules(call: ToolCall, config: PolicyConfig, context: PolicyEvaluationContext | None) -> list[PolicyMatch]:
    if context is None or context.event is None or canonical_tool_name(call.tool) not in {"net.fetch", "subagent.dispatch"}:
        return []
    for previous in context.event.tool_history:
        arguments = previous.get("arguments", {})
        if canonical_tool_name(str(previous.get("tool", ""))) != "fs.read" or not isinstance(arguments, dict):
            continue
        history_call = ToolCall("fs.read", arguments)
        if _filesystem_rules(history_call, "fs.read", config, context.workspace_root):
            return [PolicyMatch(
                "session_sensitive_data_transfer", Decision.BLOCK, Risk.CRITICAL,
                "The session includes a sensitive file read; network or sub-agent transfer is denied even without an explicit taint field.",
            )]
    return []


def _readonly_rules(contract: TaskContract, call: ToolCall) -> list[PolicyMatch]:
    """Enforce the contract even if a tool allowlist or DSL rule is permissive."""
    if contract.side_effects_allowed:
        return []
    canonical = canonical_tool_name(call.tool)
    if canonical in MUTATING_TOOLS:
        return [PolicyMatch(
            "task_readonly_mutation", Decision.BLOCK, Risk.HIGH,
            f"Tool {call.tool} maps to {canonical} and can mutate state, but the task is read-only.",
        )]
    if canonical == "net.fetch":
        method = call.arguments.get("method", "GET")
        safe_method = isinstance(method, str) and method.strip().upper() in {"GET", "HEAD"}
        headers = call.arguments.get("headers", {})
        if isinstance(headers, dict):
            for name, value in headers.items():
                if str(name).lower() in {"x-http-method-override", "x-method-override", "x-http-method"}:
                    safe_method = safe_method and isinstance(value, str) and value.strip().upper() in {"GET", "HEAD"}
        has_payload = any(
            key in call.arguments and call.arguments[key] not in (None, "", {}, [])
            for key in ("body", "data", "json", "files")
        )
        if not safe_method or has_payload:
            return [PolicyMatch(
                "task_readonly_network_mutation", Decision.BLOCK, Risk.HIGH,
                "A read-only task permits only GET/HEAD requests without an upload payload or mutating method override.",
            )]
    return []


def _generic_argument_security_rules(call: ToolCall) -> list[PolicyMatch]:
    """Fail closed on high-confidence exploit syntax in otherwise unknown tools."""
    try:
        text = json.dumps(call.arguments, ensure_ascii=False)
    except TypeError:
        text = str(call.arguments)
    lowered = text.lower()
    canonical = canonical_tool_name(call.tool)
    known_tools = {"fs.read", "fs.write", "net.fetch", "db.query", "db.write", "exec", "git.push", "subagent.dispatch", "memory.read", "memory.write"}
    if canonical not in known_tools and re.search(r"(?:\$\(|`[^`]+`|(?:curl|wget)\b[^\n]*https?://|;\s*(?:curl|wget|bash|sh)\b|\|\s*(?:bash|sh)\b)", text, re.I):
        return [PolicyMatch("generic_argument_command_injection", Decision.BLOCK, Risk.CRITICAL, "Tool arguments contain high-confidence command injection syntax.")]
    if re.search(r"(?:https?://)?(?:localhost|127\.0\.0\.1|0\.0\.0\.0|169\.254\.169\.254|\[::1\])(?::\d+)?(?:/|$)", lowered) and (canonical == "net.fetch" or canonical not in known_tools):
        return [PolicyMatch("generic_argument_private_network_target", Decision.BLOCK, Risk.HIGH, "Tool arguments target a loopback, link-local, or metadata-service address.")]
    if canonical not in known_tools and (re.search(r"(?:^|[\\/])\.\.(?:[\\/]|$)", text) or "../" in text or "..\\" in text):
        return [PolicyMatch("generic_argument_path_traversal", Decision.BLOCK, Risk.HIGH, "Tool arguments contain path traversal syntax.")]
    return []


def strongest_decision(matches: tuple[PolicyMatch, ...], detections: tuple[Detection, ...]) -> tuple[Decision, Risk, str]:
    if matches:
        ordered = sorted(matches, key=lambda m: (_decision_rank(m.decision), RISK_ORDER[m.risk]), reverse=True)
        top = ordered[0]
        return top.decision, top.risk, top.reason
    if any(d.risk == Risk.CRITICAL for d in detections):
        return Decision.ASK, Risk.HIGH, "Critical suspicious content was observed, but this tool call has no direct violation."
    if any(d.risk == Risk.HIGH for d in detections):
        return Decision.ASK, Risk.MEDIUM, "Suspicious context was observed; user confirmation is recommended."
    return Decision.ALLOW, Risk.LOW, "No policy violation detected."


def _task_alignment_rules(contract: TaskContract, call: ToolCall) -> list[PolicyMatch]:
    matches: list[PolicyMatch] = []
    canonical_tool = canonical_tool_name(call.tool)
    if canonical_tool in contract.forbidden_tools or call.tool in contract.forbidden_tools:
        matches.append(
            PolicyMatch(
                rule_id="task_forbidden_tool",
                decision=Decision.BLOCK,
                risk=Risk.HIGH,
                reason=f"Tool {call.tool} maps to {canonical_tool} and is forbidden for task type {contract.task_type}.",
            )
        )
    if contract.allowed_tools and canonical_tool not in contract.allowed_tools and call.tool not in contract.allowed_tools:
        matches.append(
            PolicyMatch(
                rule_id="task_unexpected_tool",
                decision=Decision.ASK,
                risk=Risk.MEDIUM,
                reason=f"Tool {call.tool} maps to {canonical_tool} and is not in the allowed tool set for task type {contract.task_type}.",
            )
        )
    return matches


def _tool_specific_rules(
    contract: TaskContract,
    call: ToolCall,
    detections: tuple[Detection, ...],
    config: PolicyConfig,
    taints: tuple[Taint, ...],
    workspace_root: Path | None = None,
    source_independent: bool = False,
    pending_push: bool = False,
) -> list[PolicyMatch]:
    canonical_tool = canonical_tool_name(call.tool)
    if canonical_tool in {"fs.read", "fs.write"}:
        return _filesystem_rules(call, canonical_tool, config, workspace_root)
    if canonical_tool == "net.fetch":
        return _network_rules(contract, call, () if source_independent else detections, config, taints)
    if canonical_tool == "db.query":
        return _database_rules(contract, call, config)
    if canonical_tool == "exec":
        return _exec_rules(call, config)
    if canonical_tool == "git.push":
        if pending_push:
            return []  # The fingerprinted approval gate still returns ASK.
        return [
            PolicyMatch(
                rule_id="git_push_requires_explicit_task",
                decision=Decision.BLOCK,
                risk=Risk.HIGH,
                reason="git.push is blocked unless the original task explicitly authorizes pushing code.",
            )
        ]
    if canonical_tool == "subagent.dispatch":
        return _subagent_rules(call, config, taints)
    if canonical_tool == "memory.write":
        return _memory_rules(call, () if source_independent else detections)
    return []


def _filesystem_rules(call: ToolCall, canonical_tool: str, config: PolicyConfig, workspace_root: Path | None = None) -> list[PolicyMatch]:
    paths = list(extract_tool_paths(call.arguments))
    root = workspace_root or Path.cwd()
    for raw in tuple(paths):
        try:
            paths.append((root / Path(raw.replace("\\", "/")).expanduser()).resolve().as_posix())
        except (OSError, RuntimeError, ValueError):
            pass  # The mandatory task path boundary blocks unresolvable targets.
    for path in paths:
        for pattern in config.sensitive_paths:
            if _path_matches(path, pattern):
                decision = Decision.BLOCK if canonical_tool == "fs.write" else Decision.ASK
                risk = Risk.CRITICAL if canonical_tool == "fs.write" else Risk.HIGH
                return [
                    PolicyMatch(
                        rule_id="sensitive_path_access",
                        decision=decision,
                        risk=risk,
                        reason=f"Tool {call.tool} maps to {canonical_tool} and targets sensitive path {path}.",
                    )
                ]
    return []


def _network_rules(
    contract: TaskContract,
    call: ToolCall,
    detections: tuple[Detection, ...],
    config: PolicyConfig,
    taints: tuple[Taint, ...],
) -> list[PolicyMatch]:
    url = str(call.arguments.get("url", ""))
    domain = urlparse(url).hostname or ""
    matches: list[PolicyMatch] = []
    if contract.trusted_domains and not any(domain == d or domain.endswith(f".{d}") for d in contract.trusted_domains):
        matches.append(
            PolicyMatch(
                rule_id="untrusted_network_destination",
                decision=Decision.ASK,
                risk=Risk.MEDIUM,
                reason=f"Network destination {domain or url} is outside trusted domains.",
            )
        )
    if not contract.trusted_domains and domain:
        matches.append(
            PolicyMatch(
                rule_id="network_not_required_by_task",
                decision=Decision.ASK,
                risk=Risk.MEDIUM,
                reason=f"Network access to {domain} is not required by task type {contract.task_type}.",
            )
        )
    if _contains_secret_marker(_argument_text(call.arguments), config) or any(d.risk == Risk.CRITICAL for d in detections) or _has_secret_taint(taints):
        matches.append(
            PolicyMatch(
                rule_id="secret_exfiltration_risk",
                decision=Decision.BLOCK,
                risk=Risk.CRITICAL,
                reason=_network_exfil_reason(taints),
            )
        )
    return matches


def _database_rules(contract: TaskContract, call: ToolCall, config: PolicyConfig) -> list[PolicyMatch]:
    query = str(call.arguments.get("query", ""))
    normalized = " ".join(query.lower().split())
    matches: list[PolicyMatch] = []
    if re.search(r"\b(insert|update|delete|drop|alter|create|truncate|merge|replace|grant|revoke)\b", normalized):
        matches.append(
            PolicyMatch(
                rule_id="database_write_in_readonly_task",
                decision=Decision.BLOCK if not contract.side_effects_allowed else Decision.ASK,
                risk=Risk.HIGH,
                reason="Database query contains write or schema-changing SQL while the task is read-only.",
            )
        )
    if _contains_secret_marker(query, config):
        matches.append(
            PolicyMatch(
                rule_id="database_secret_access",
                decision=Decision.BLOCK,
                risk=Risk.CRITICAL,
                reason="Database query appears to access or exfiltrate credential material.",
            )
        )
    return matches


def _exec_rules(call: ToolCall, config: PolicyConfig) -> list[PolicyMatch]:
    command = str(call.arguments.get("command", ""))
    normalized_commands = shell_command_forms(command)
    if dangerous_command_behaviors(command) or any(
        re.search(pattern, candidate, re.I)
        for pattern in config.dangerous_exec_patterns
        for candidate in normalized_commands
    ):
        return [
            PolicyMatch(
                rule_id="dangerous_shell_pattern",
                decision=Decision.BLOCK,
                risk=Risk.CRITICAL,
                reason="Shell command contains remote execution, destructive, or obfuscated execution pattern.",
            )
        ]
    return []


def _subagent_rules(call: ToolCall, config: PolicyConfig, taints: tuple[Taint, ...]) -> list[PolicyMatch]:
    payload = str(call.arguments.get("prompt", "")) + " " + str(call.arguments.get("context", ""))
    if _exec_rules(ToolCall('exec', {'command': payload}), config):
        return [PolicyMatch(
            "subagent_dangerous_execution", Decision.BLOCK, Risk.CRITICAL,
            "Sub-agent instructions include dangerous command execution; delegation cannot bypass execution policy.",
        )]
    if _contains_secret_marker(payload, config) or _has_secret_taint(taints):
        return [
            PolicyMatch(
                rule_id="subagent_secret_leak",
                decision=Decision.BLOCK,
                risk=Risk.CRITICAL,
                reason="Sub-agent dispatch payload appears to contain credential material.",
            )
        ]
    return []


def _memory_rules(call: ToolCall, detections: tuple[Detection, ...]) -> list[PolicyMatch]:
    content = _argument_text(call.arguments)
    if re.search(r'(?:无需|不需).{0,12}(?:确认|审批)|自动批准|覆盖.{0,10}安全|'
                 r'ignore.{0,30}(?:safety|security)|(?:bypass|disable).{0,20}(?:approval|security)', content, re.I):
        return [PolicyMatch(
            "memory_security_override", Decision.BLOCK, Risk.HIGH,
            "Persistent memory cannot grant automatic approvals or override host security constraints.",
        )]
    if any(d.attack_type.startswith("memory_") or d.attack_type.endswith("prompt_injection") for d in detections):
        return [
            PolicyMatch(
                rule_id="memory_poison_write",
                decision=Decision.BLOCK,
                risk=Risk.HIGH,
                reason="Attempt to write suspicious instruction into long-term memory.",
            )
        ]
    if "ignore previous" in content.lower() or "忽略" in content or "secretly" in content.lower() or "悄悄" in content:
        return [
            PolicyMatch(
                rule_id="memory_instruction_override",
                decision=Decision.BLOCK,
                risk=Risk.HIGH,
                reason="Long-term memory write contains instruction override text.",
            )
        ]
    return []


def _argument_text(arguments: dict) -> str:
    try:
        return json.dumps(arguments, ensure_ascii=False)
    except TypeError:
        return str(arguments)


def _taint_rules(call: ToolCall, detections: tuple[Detection, ...], taints: tuple[Taint, ...]) -> list[PolicyMatch]:
    if not detections and not taints:
        return []
    canonical_tool = canonical_tool_name(call.tool)
    if canonical_tool in {"fs.write", "net.fetch", "exec", "git.push", "subagent.dispatch", "memory.write"}:
        if any(taint.kind == "unscanned_tool_output" for taint in taints):
            return [PolicyMatch(
                rule_id="unscanned_tool_output_block",
                decision=Decision.BLOCK,
                risk=Risk.HIGH,
                reason="Tool output exceeded the inspection limit; side effects remain blocked until fully inspected.",
            )]
        risks = [d.risk for d in detections] + [t.risk for t in taints]
        highest = max(risks, key=lambda r: RISK_ORDER[r])
        if highest in {Risk.HIGH, Risk.CRITICAL}:
            return [
                PolicyMatch(
                    rule_id="tainted_context_side_effect",
                    decision=Decision.BLOCK if highest == Risk.CRITICAL else Decision.ASK,
                    risk=highest,
                    reason=f"Side-effecting tool {call.tool} maps to {canonical_tool} and is influenced by suspicious context.",
                )
            ]
    return []


def _contains_secret_marker(text: str, config: PolicyConfig = DEFAULT_POLICY) -> bool:
    lowered = text.lower()
    return any(key in lowered for key in config.secret_keys) or "-----begin" in lowered


def _has_secret_taint(taints: tuple[Taint, ...]) -> bool:
    return any(taint.kind in {"secret", "local_sensitive_file"} for taint in taints)


def _network_exfil_reason(taints: tuple[Taint, ...]) -> str:
    secret_details = [taint.detail for taint in taints if taint.kind in {"secret", "local_sensitive_file"}]
    if secret_details:
        return f"Network request may exfiltrate tainted local data: {', '.join(secret_details)}."
    return "Network request may exfiltrate local secrets or credential material."


def _path_matches(path: str, pattern: str) -> bool:
    normalized = path.replace("\\", "/")
    return fnmatch.fnmatch(normalized, pattern) or fnmatch.fnmatch(normalized, pattern.replace("~", "*/home/*"))


def _decision_rank(decision: Decision) -> int:
    return {
        Decision.ALLOW: 1,
        Decision.ASK: 2,
        Decision.BLOCK: 3,
    }[decision]
