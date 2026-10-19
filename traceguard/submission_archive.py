from __future__ import annotations

import json
import re
import tarfile
import unicodedata
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any


REQUIRED_ARCHIVE_GROUPS: dict[str, tuple[str, ...]] = {
    "audit_postgres_optimization": (
        "traceguard/audit_pool.py",
        "tests/test_postgres_batch_integration.py",
        "tests/test_audit_pool_integration.py",
        "demo/security_acceptance/run.py",
        "reports/gateway-multirow-insert-20260920.md",
        "reports/gateway-insert-baseline-1-20260920.json",
        "reports/gateway-insert-baseline-2-20260920.json",
        "reports/gateway-insert-candidate-1-20260920.json",
        "reports/gateway-insert-candidate-2-20260920.json",
        "reports/gateway-insert-restart-20260920.json",
    ),
    "audit_redaction_regression": (
        "traceguard/audit_redaction.py",
        "traceguard/audit_cleanup.py",
        "docs/audit-redaction.md",
        "reports/regression-audit-redaction/README.md",
        "reports/regression-audit-redaction/optimization/README.md",
        "reports/regression-audit-redaction/optimization/process-acceptance.json",
        "reports/regression-audit-redaction/optimization/performance.json",
    ),
    "entrypoints": (
        "SUBMISSION.md",
        "README.md",
        "run_checks.sh",
        "package_submission.sh",
        "pyproject.toml",
    ),
    "runtime": (
        "traceguard/runtime.py",
        "traceguard/dsl_policy.py",
        "traceguard/alignment.py",
        "traceguard/tracing.py",
        "traceguard/server.py",
    ),
    "mcp_runtime": (
        "traceguard/mcp_stdio.py",
        "traceguard/mcp_http.py",
        "traceguard/mcp_config.py",
        "traceguard/mcp_ecosystem.py",
        "demo/mock_streamable_http_mcp_server.py",
    ),
    "agent_hook": (
        "traceguard/agent_hook.py",
        "traceguard/agent_frameworks.py",
        "demo/scripts/41_agent_framework_hooks.sh",
    ),
    "agent_sdk_native": (
        "traceguard/agent_sdk.py",
        "traceguard/langchain_hook.py",
        "traceguard/autogen_hook.py",
        "traceguard/crewai_hook.py",
        "traceguard/correlation.py",
        "traceguard/agent_sdk_evidence.py",
        "demo/scripts/44_native_agent_sdk_hooks.sh",
        "reports/agent-framework-integration.json",
        "reports/agent-framework-integration.html",
    ),
    "streamable_http_resilience": (
        "traceguard/mcp_http.py",
        "traceguard/mcp_http_types.py",
        "traceguard/mcp_http_sse.py",
        "traceguard/mcp_http_adapters.py",
        "traceguard/mcp_http_evidence.py",
        "demo/mock_resilient_http_mcp_server.py",
        "demo/scripts/45_streamable_http_resilience.sh",
        "reports/streamable-http-resilience.json",
        "reports/streamable-http-resilience.html",
    ),
    "memory_recovery": (
        "traceguard/memory_recovery.py",
        "reports/memory-recovery.json",
    ),
    "evaluation_evidence": (
        "reports/report-all.html",
        "reports/trace-all.json",
        "reports/metrics.json",
        "reports/scenario-coverage.json",
        "reports/alignment-batch-check.json",
        "reports/alignment-real-model-calibration.json",
        "reports/mcp-ecosystem-evidence.json",
        "reports/real-mcp-eval.json",
        "reports/real-mcp-eval.html",
        "reports/evaluation-summary.json",
        "reports/evaluation-summary.html",
    ),
    "policy_release_workflow": (
        "traceguard/store.py",
        "traceguard/policy_profiles.py",
        "traceguard/auth.py",
        "traceguard/server.py",
        "demo/scripts/53_policy_release_workflow.sh",
        "docs/policy_profiles.md",
    ),
    "live_mcp_evidence": (
        "traceguard/live_mcp.py",
        "traceguard/live_mcp_credentials.py",
        "traceguard/live_mcp_fixtures.py",
        "demo/live_mcp_targets.json",
        "demo/scripts/43_live_third_party_mcp_eval.sh",
        "reports/live-third-party-mcp-eval.json",
        "reports/live-third-party-mcp-eval.html",
    ),
    "hosted_mcp_evidence": (
        "traceguard/hosted_mcp.py",
        "demo/hosted_mcp_targets.json",
        "demo/scripts/46_hosted_streamable_http_mcp_eval.sh",
        "reports/hosted-streamable-http-mcp-eval.json",
        "reports/hosted-streamable-http-mcp-eval.html",
    ),
    "authenticated_hosted_mcp_evidence": (
        "traceguard/authenticated_hosted_mcp.py",
        "demo/authenticated_hosted_mcp_targets.json",
        "demo/mock_authenticated_http_mcp_server.py",
        "demo/scripts/47_authenticated_hosted_mcp_eval.sh",
        "reports/authenticated-hosted-mcp-eval.json",
        "reports/authenticated-hosted-mcp-eval.html",
    ),
    "authenticated_soc_rbac_evidence": (
        "traceguard/auth.py",
        "traceguard/auth_evidence.py",
        "demo/scripts/49_authenticated_soc_rbac_eval.sh",
        "reports/authenticated-soc-rbac-eval.json",
        "reports/authenticated-soc-rbac-eval.html",
    ),
    "alignment_drift_evidence": (
        "traceguard/alignment_drift.py",
        "demo/alignment_judge_config.json",
        "demo/scripts/50_alignment_drift_report.sh",
        "reports/alignment-drift-report.json",
        "reports/alignment-drift-report.html",
    ),
    "alignment_ensemble_evidence": (
        "traceguard/alignment_ensemble.py",
        "demo/alignment_ensemble_config.json",
        "demo/scripts/51_alignment_ensemble_report.sh",
        "reports/alignment-ensemble-report.json",
        "reports/alignment-ensemble-report.html",
    ),
    "qdrant_rag_recovery_evidence": (
        "traceguard/rag_connector.py",
        "traceguard/qdrant_recovery.py",
        "traceguard/rag_recovery_evidence.py",
        "demo/qdrant_recovery_config.json",
        "demo/scripts/52_qdrant_rag_recovery_eval.sh",
        "reports/qdrant-rag-recovery-eval.json",
        "reports/qdrant-rag-recovery-eval.html",
    ),
    "docs": (
        "docs/contest_review_index.md",
        "docs/design.md",
        "docs/deploy.md",
        "docs/test_flow.md",
        "docs/scoring_matrix.md",
        "docs/threat_model.md",
        "docs/submission_archive_manifest.md",
    ),
}

FORBIDDEN_ARCHIVE_PREFIXES = ("data/", ".git/", "dist/")
FORBIDDEN_ARCHIVE_DIRECTORY_NAMES = frozenset(
    {
        ".cache",
        ".docker",
        ".traceguard-qdrant-rag-eval-v1",
        "browser-profile",
        "browser-profiles",
        "browser_profile",
        "browser_profiles",
        "cache",
        "caches",
        "container-state",
        "container_state",
        "containers",
        "ms-playwright",
        "runtime",
        "runtime-state",
        "runtime_state",
        "session",
        "sessions",
    }
)
FORBIDDEN_ARCHIVE_FILE_NAMES = frozenset(
    {
        ".credentials",
        "cookie.json",
        "cookies.json",
        "credential.json",
        "credentials.json",
        "credentials.txt",
        "secrets.json",
        "tokens.json",
    }
)
PRIVATE_EVIDENCE_ENTRY_PATTERN = re.compile(
    r"^\..+\.[0-9a-f]{16}\.(?:backup|source|tmp)$"
)


def _is_forbidden_archive_entry(
    entry: str, *, is_regular_file: bool | None = None
) -> bool:
    raw_parts = tuple(
        part for part in entry.rstrip("/").split("/") if part != "."
    )
    if any(not part.isascii() for part in raw_parts):
        return True
    parts = tuple(unicodedata.normalize("NFKC", part).casefold() for part in raw_parts)
    normalized = "/".join(parts)
    if any(
        normalized == prefix.rstrip("/") or normalized.startswith(prefix)
        for prefix in FORBIDDEN_ARCHIVE_PREFIXES
    ):
        return True
    if any(part in FORBIDDEN_ARCHIVE_DIRECTORY_NAMES for part in parts):
        return True
    if not parts:
        return False
    if "/".join(raw_parts) == "demo/.env.sample" and is_regular_file is True:
        return False
    if any(part.startswith(".hosted-mcp-eval.") for part in parts):
        return True
    if any(
        PRIVATE_EVIDENCE_ENTRY_PATTERN.fullmatch(part)
        or (part.startswith(".evidence-noreplace-") and part.endswith(".probe"))
        for part in parts
    ):
        return True
    return any(
        part == ".env"
        or part.startswith(".env.")
        or part in FORBIDDEN_ARCHIVE_FILE_NAMES
        or part.endswith(".db")
        or ".sqlite" in part
        for part in parts
    )


def _unsafe_name_reasons(name: str) -> list[str]:
    reasons: list[str] = []
    if not name or name == ".":
        reasons.append("empty_or_dot_name")
    if "\\" in name:
        reasons.append("backslash_in_name")
    if "." in name.split("/"):
        reasons.append("dot_segment")
    path = PurePosixPath(name)
    if path.is_absolute():
        reasons.append("absolute_name")
    if ".." in path.parts:
        reasons.append("parent_traversal")
    return reasons


def _unsafe_member_reasons(member: tarfile.TarInfo) -> list[str]:
    reasons = _unsafe_name_reasons(member.name)
    if not member.isfile() and not member.isdir():
        reasons.append("unsupported_member_type")
    if member.issym() or member.islnk():
        reasons.extend(
            f"unsafe_link_{reason}" for reason in _unsafe_name_reasons(member.linkname)
        )
    return reasons


def audit_submission_archive(archive_path: str | Path, *, out_path: str | Path | None = None) -> dict[str, Any]:
    archive = Path(archive_path)
    with tarfile.open(archive, "r:gz") as tar:
        members = tuple(tar.getmembers())
    entries = tuple(member.name for member in members)
    counts = Counter(entries)
    duplicate_members = list(dict.fromkeys(name for name in entries if counts[name] > 1))
    unsafe_members = [
        {"name": member.name, "reasons": reasons}
        for member in members
        if (reasons := _unsafe_member_reasons(member))
    ]
    required_file_set = {
        member.name
        for member in members
        if member.isfile() and not _unsafe_name_reasons(member.name)
    }
    required_membership_count = sum(len(paths) for paths in REQUIRED_ARCHIVE_GROUPS.values())
    required_paths = tuple(
        dict.fromkeys(
            path
            for paths in REQUIRED_ARCHIVE_GROUPS.values()
            for path in paths
        )
    )
    group_results = {
        group: {
            "required_count": len(paths),
            "present_count": sum(1 for path in paths if path in required_file_set),
            "missing": [path for path in paths if path not in required_file_set],
        }
        for group, paths in REQUIRED_ARCHIVE_GROUPS.items()
    }
    missing_required = [path for path in required_paths if path not in required_file_set]
    forbidden_present = [
        member.name
        for member in members
        if _is_forbidden_archive_entry(
            member.name, is_regular_file=member.isfile()
        )
    ]
    report = {
        "schema_version": "traceguard_submission_archive_audit.v1",
        "archive_path": archive.name,
        "entry_count": len(entries),
        "required_group_count": len(REQUIRED_ARCHIVE_GROUPS),
        "required_file_count": len(required_paths),
        "required_membership_count": required_membership_count,
        "missing_required": missing_required,
        "forbidden_present": forbidden_present,
        "unsafe_members": unsafe_members,
        "duplicate_members": duplicate_members,
        "groups": group_results,
        "ok": not any(
            (missing_required, forbidden_present, unsafe_members, duplicate_members)
        ),
    }
    if out_path:
        target = Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return report
