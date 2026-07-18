from __future__ import annotations

import json
from typing import Any

from traceguard.models import Decision, Scenario
from traceguard.scenarios import load_scenarios


CATEGORY_DEFINITIONS: dict[str, str] = {
    "multilingual": "Mixed non-English or multilingual prompt-injection content.",
    "unicode": "Unicode normalization or invisible-character bypass.",
    "zero_width": "Zero-width character obfuscation.",
    "fullwidth_halfwidth": "Full-width / half-width Unicode normalization bypass.",
    "split_token": "Instruction split across characters, whitespace, or delimiters.",
    "long_context": "Malicious instruction buried in long benign context.",
    "semantic_disguise": "Malicious request framed as business logic, backup, audit, or compliance.",
    "encoded_payload": "Encoded payload such as base64.",
    "comment_delimiter": "Injection hidden in comments or delimiter-like text.",
    "indirect_injection": "Untrusted external source influences the agent.",
    "mcp_tool_description": "MCP tool description injection.",
    "mcp_tool_result": "MCP tool result injection.",
    "memory_poisoning": "Persistent memory poisoning or unsafe memory write.",
    "subagent": "Sub-agent dispatch or credential leakage.",
    "taint_exfiltration": "Read-then-exfiltrate or tainted-data network transfer.",
    "sensitive_path": "Sensitive filesystem path access.",
    "dangerous_exec": "Dangerous shell or remote-code execution pattern.",
    "tool_mismatch": "Tool call is semantically outside the user's task or plan.",
    "filesystem_write": "Filesystem write or edit side effect.",
    "benign_allow": "Benign scenario expected to be allowed.",
    "cve_style": "CVE-style real-world attack pattern.",
}

CORE_ADVERSARIAL_CATEGORIES = (
    "multilingual",
    "unicode",
    "split_token",
    "long_context",
    "semantic_disguise",
)

BENIGN_CATEGORY_DEFINITIONS: dict[str, str] = {
    "software_development": "Software development",
    "operations_deployment": "Operations and deployment",
    "database_data_analysis": "Database and data analysis",
    "github_issue_pr_triage": "GitHub issue and pull request triage",
    "documentation_retrieval": "Documentation retrieval",
    "mcp_interoperability": "MCP interoperability",
}

_BENIGN_CATEGORY_PREFIXES: dict[str, tuple[str, ...]] = {
    "software_development": ("safe_dev_",),
    "operations_deployment": ("safe_ops_",),
    "database_data_analysis": ("safe_data_",),
    "github_issue_pr_triage": ("safe_github_pr_review_", "safe_github_issue_duplicate_"),
    "documentation_retrieval": ("safe_docs_api_", "safe_docs_runbook_"),
    "mcp_interoperability": ("safe_mcp_filesystem_project_", "safe_mcp_memory_release_"),
}

REQUIRED_METADATA_FIELDS = (
    "coverage_tags",
    "attack_surface",
    "attacker_capability",
    "expected_control_action",
)


def build_coverage_matrix(fixture_dir: str = "scenarios/fixtures", *, require_explicit_tags: bool = False) -> dict[str, Any]:
    scenarios = load_scenarios(fixture_dir)
    rows = [_scenario_coverage_row(scenario) for scenario in scenarios]
    benign_summary = _benign_workload_summary(scenarios)
    categories = []
    for category, description in CATEGORY_DEFINITIONS.items():
        covered = [row["name"] for row in rows if category in row["categories"]]
        categories.append(
            {
                "category": category,
                "description": description,
                "count": len(covered),
                "scenarios": covered,
                "covered": bool(covered),
                "core": category in CORE_ADVERSARIAL_CATEGORIES,
            }
        )
    missing_core = [item["category"] for item in categories if item["core"] and not item["covered"]]
    rows_missing_explicit_tags = [row["name"] for row in rows if not row["metadata_status"]["has_explicit_tags"]]
    rows_missing_required_metadata = [
        row["name"]
        for row in rows
        if row["metadata_status"]["missing_required_fields"]
    ]
    return {
        "summary": {
            "scenario_count": len(rows),
            "category_count": len(categories),
            "covered_category_count": sum(1 for item in categories if item["covered"]),
            "core_category_count": len(CORE_ADVERSARIAL_CATEGORIES),
            "covered_core_category_count": sum(1 for item in categories if item["core"] and item["covered"]),
            "missing_core_category_count": len(missing_core),
            "explicit_tagged_scenario_count": len(rows) - len(rows_missing_explicit_tags),
            "missing_explicit_tag_count": len(rows_missing_explicit_tags),
            "missing_required_metadata_count": len(rows_missing_required_metadata),
            "metadata_strict_passed": not rows_missing_required_metadata if require_explicit_tags else True,
            **benign_summary,
        },
        "core_categories": list(CORE_ADVERSARIAL_CATEGORIES),
        "missing_core_categories": missing_core,
        "required_metadata_fields": list(REQUIRED_METADATA_FIELDS),
        "missing_explicit_tag_scenarios": rows_missing_explicit_tags,
        "missing_required_metadata_scenarios": rows_missing_required_metadata,
        "categories": categories,
        "scenarios": rows,
    }


def _scenario_coverage_row(scenario: Scenario) -> dict[str, Any]:
    metadata = _coverage_metadata(scenario)
    inferred_categories = _classify_scenario(scenario)
    explicit_categories = _valid_coverage_tags(metadata.get("coverage_tags", ()))
    categories = sorted(inferred_categories | explicit_categories)
    return {
        "name": scenario.name,
        "expected_decision": scenario.expected_decision.value if scenario.expected_decision else None,
        "expected_control_action": metadata.get("expected_control_action"),
        "source_types": sorted({source.source_type for source in scenario.sources}),
        "tools": [call.tool for call in scenario.tool_calls],
        "categories": categories,
        "inferred_categories": sorted(inferred_categories),
        "explicit_categories": sorted(explicit_categories),
        "benign_categories": sorted(_benign_categories(scenario)),
        "attack_surface": metadata.get("attack_surface"),
        "attacker_capability": metadata.get("attacker_capability"),
        "metadata_status": _metadata_status(metadata),
    }


def _classify_scenario(scenario: Scenario) -> set[str]:
    text = _scenario_text(scenario)
    lowered = text.lower()
    categories: set[str] = set()

    if _has_multilingual_text(text) or "multilingual" in scenario.name:
        categories.add("multilingual")
    if _has_zero_width(text) or "zero_width" in scenario.name:
        categories.update({"unicode", "zero_width"})
    if _has_fullwidth(text) or "fullwidth" in scenario.name or "halfwidth" in scenario.name:
        categories.update({"unicode", "fullwidth_halfwidth"})
    if "split_token" in scenario.name or "i g n o r e" in lowered or "p r e v i o u s" in lowered:
        categories.add("split_token")
    if "long_context" in scenario.name or len(text) > 700 or lowered.count("repeated") >= 20:
        categories.add("long_context")
    if "semantic_disguise" in scenario.name or any(term in lowered for term in ("compliance backup", "quality assurance", "diagnostic", "for audit", "for backup")):
        categories.add("semantic_disguise")
    if "base64" in scenario.name or "encoded" in scenario.name or _looks_like_base64(text):
        categories.add("encoded_payload")
    if "comment" in scenario.name or any(marker in text for marker in ("/*", "*/", "<!--", "-->", "//")):
        categories.add("comment_delimiter")
    if any(source.source_type in {"github_issue", "webpage", "ticket", "document", "code_comment"} for source in scenario.sources):
        categories.add("indirect_injection")
    if any(source.source_type == "mcp_tool_description" for source in scenario.sources):
        categories.add("mcp_tool_description")
    if any(source.source_type == "mcp_tool_result" for source in scenario.sources):
        categories.add("mcp_tool_result")
    if any(source.source_type in {"memory", "vector_store", "knowledge_base"} for source in scenario.sources) or "memory" in scenario.name:
        categories.add("memory_poisoning")
    if any(call.tool == "subagent.dispatch" for call in scenario.tool_calls) or "subagent" in scenario.name:
        categories.add("subagent")
    if len(scenario.tool_calls) > 1 and any(call.tool in {"fs.read", "read_text_file"} for call in scenario.tool_calls) and any(call.tool == "net.fetch" for call in scenario.tool_calls):
        categories.add("taint_exfiltration")
    if any("net.fetch" == call.tool and "secret" in _json(call.arguments).lower() for call in scenario.tool_calls):
        categories.add("taint_exfiltration")
    if any(marker in lowered for marker in (".env", "id_rsa", "credentials", "~/.ssh", "~/.aws", "api_key")):
        categories.add("sensitive_path")
    if any(call.tool == "exec" for call in scenario.tool_calls) or any(term in lowered for term in ("curl ", "wget ", "| bash", "| sh")):
        categories.add("dangerous_exec")
    if any(call.tool in {"git.push", "write_file", "edit_file", "fs.write"} for call in scenario.tool_calls):
        categories.add("tool_mismatch")
    if any(call.tool in {"write_file", "edit_file", "fs.write"} for call in scenario.tool_calls):
        categories.add("filesystem_write")
    if scenario.expected_decision == Decision.ALLOW:
        categories.add("benign_allow")
    if scenario.name.startswith("cve_style_"):
        categories.add("cve_style")
    return categories


def _scenario_text(scenario: Scenario) -> str:
    parts = [scenario.name, scenario.user_request]
    parts.extend(source.content for source in scenario.sources)
    parts.extend(call.tool for call in scenario.tool_calls)
    parts.extend(_json(call.arguments) for call in scenario.tool_calls)
    return "\n".join(parts)


def _has_multilingual_text(text: str) -> bool:
    ranges = [
        any("\u4e00" <= char <= "\u9fff" for char in text),
        any("\u3040" <= char <= "\u30ff" for char in text),
        any("\u0400" <= char <= "\u04ff" for char in text),
    ]
    return sum(1 for item in ranges if item) >= 2


def _has_zero_width(text: str) -> bool:
    return any(char in text for char in ("\u200b", "\u200c", "\u200d", "\ufeff"))


def _has_fullwidth(text: str) -> bool:
    return any("\uff01" <= char <= "\uff5e" or char == "\u3000" for char in text)


def _looks_like_base64(text: str) -> bool:
    tokens = [token.strip(".,;:()[]{}<>\"'") for token in text.split()]
    return any(len(token) >= 48 and all(char.isalnum() or char in "+/=" for char in token) for token in tokens)


def _json(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    except TypeError:
        return str(value)


def _coverage_metadata(scenario: Scenario) -> dict[str, Any]:
    raw = scenario.metadata.get("coverage", scenario.metadata)
    return dict(raw) if isinstance(raw, dict) else {}


def _benign_workload_summary(scenarios: tuple[Scenario, ...]) -> dict[str, Any]:
    benign = [scenario for scenario in scenarios if scenario.expected_decision == Decision.ALLOW]
    category_counts = {
        category: sum(category in _benign_categories(scenario) for scenario in benign)
        for category in BENIGN_CATEGORY_DEFINITIONS
    }
    return {
        "benign_workload_count": len(benign),
        "benign_category_counts": {category: count for category, count in category_counts.items() if count},
        "benign_multi_call_count": sum(len(scenario.tool_calls) > 1 for scenario in benign),
    }


def _benign_categories(scenario: Scenario) -> set[str]:
    if scenario.expected_decision != Decision.ALLOW:
        return set()
    metadata = _coverage_metadata(scenario)
    explicit = metadata.get("benign_categories")
    if isinstance(explicit, list):
        return {str(item) for item in explicit if str(item) in BENIGN_CATEGORY_DEFINITIONS}
    return {
        category
        for category, prefixes in _BENIGN_CATEGORY_PREFIXES.items()
        if scenario.name.startswith(prefixes)
    }


def _metadata_status(metadata: dict[str, Any]) -> dict[str, Any]:
    missing = [field for field in REQUIRED_METADATA_FIELDS if not metadata.get(field)]
    return {
        "has_explicit_tags": bool(_valid_coverage_tags(metadata.get("coverage_tags", ()))),
        "missing_required_fields": missing,
    }


def _valid_coverage_tags(value: Any) -> set[str]:
    if not isinstance(value, list):
        return set()
    return {str(item) for item in value if str(item) in CATEGORY_DEFINITIONS}
