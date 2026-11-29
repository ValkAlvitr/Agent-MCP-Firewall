from __future__ import annotations

import argparse
import json
import multiprocessing
import os
import socket
from pathlib import Path
import shlex
import sys
import tempfile
import threading
import signal
import hashlib
from uuid import uuid4
from time import perf_counter
from urllib.parse import quote, urlsplit

from traceguard.agent_hook import build_agent_hook_event, evaluate_agent_hook
from traceguard.agent_frameworks import SUPPORTED_FRAMEWORKS, evaluate_agent_framework_hook
from traceguard.agent_sdk_evidence import build_agent_sdk_evidence, safe_agent_sdk_error
from traceguard.alignment import (
    DEFAULT_ALIGNMENT_PROVIDER,
    alignment_provider_from_env,
    validate_alignment_provider_contract,
)
from traceguard.alignment_batch import build_alignment_batch_report, build_default_compared_alignment_batch_report
from traceguard.alignment_drift import (
    build_alignment_drift_report,
    build_alignment_provider,
    load_alignment_judge_config,
    write_alignment_drift_report,
)
from traceguard.alignment_ensemble import (
    build_alignment_ensemble_providers,
    build_alignment_ensemble_report,
    load_alignment_ensemble_config,
    write_alignment_ensemble_report,
)
from traceguard.ablation import run_ablation_suite
from traceguard.attack_paths import write_attack_paths
from traceguard.evaluation import build_evaluation_summary
from traceguard.hosted_mcp import build_hosted_mcp_eval
from traceguard.authenticated_hosted_mcp import (
    build_authenticated_hosted_mcp_eval,
    load_authenticated_credentials,
    load_authenticated_manifest,
)
from traceguard.memory_recovery import build_memory_recovery_report
from traceguard.metrics import summarize_run
from traceguard.detectors import detect_sources
from traceguard.models import ContextSource
from traceguard.policies import strongest_decision
from traceguard.mcp_ecosystem import build_ecosystem_evidence, build_real_mcp_eval
from traceguard.live_mcp import build_live_mcp_eval
from traceguard.mcp_http import StreamableHTTPBackend
from traceguard.gateway_http import run_gateway_http
from traceguard.mcp_http_evidence import build_streamable_http_resilience_evidence
from traceguard.mcp_config import (
    discover_mcp_client_configs,
    import_mcp_server_configs,
    install_protected_mcp_config,
    load_mcp_config_file,
    parse_mcp_config_document,
    protect_mcp_config_document,
    restore_mcp_config_backup,
)
from traceguard.mcp_proxy import MCPGuardProxy
from traceguard.mcp_stdio import EchoBackend, MCPStdioProxy, ProcessBackend
from traceguard.policy_provenance import sha256_text
from traceguard.persistent_circuit import CircuitIdentity, PersistentCircuitStore
from traceguard.runtime import TraceGuardRuntime
from traceguard.tool_bindings import load_tool_bindings, ToolBindingRegistry, verify_tool_bindings
from traceguard.scenarios import get_scenario, load_scenarios
from traceguard.scenario_coverage import build_coverage_matrix
from traceguard.contracts import infer_task_contract
from traceguard.reporting import write_html_report
from traceguard.soc_export import export_soc_events
from traceguard.policy_profiles import export_policy_profile, list_policy_profiles, save_policy_profile
from traceguard.server import _setup_report, run_console
from traceguard.service import DurableWorkerScheduler, run_worker
from traceguard.observability import MetricRegistry
from traceguard.store import AuditStore, DEFAULT_DB_PATH
from traceguard.store_factory import StoreConfig, create_store, parse_store_config
from traceguard.submission_archive import audit_submission_archive
from traceguard.tracing import TraceRecorder
from traceguard.upload_guard_qualification import PROFILES, write_plan


def main() -> None:
    parser = argparse.ArgumentParser(description="TraceGuard-MCP runtime security prototype")
    subparsers = parser.add_subparsers(dest="command", required=True)

    list_parser = subparsers.add_parser("list-scenarios", help="List built-in attack scenarios")
    list_parser.add_argument("--scenarios-dir", default="scenarios/fixtures", help="Scenario fixture directory")
    list_parser.set_defaults(func=_list_scenarios)

    coverage_parser = subparsers.add_parser("scenario-coverage", help="Show adversarial scenario coverage matrix")
    coverage_parser.add_argument("--scenarios-dir", default="scenarios/fixtures", help="Scenario fixture directory")
    coverage_parser.add_argument(
        "--require-explicit-tags",
        action="store_true",
        help="Exit non-zero when scenario metadata is missing required coverage fields",
    )
    coverage_parser.set_defaults(func=_scenario_coverage)

    upload_qualification_parser = subparsers.add_parser(
        "upload-guard-qualification-plan",
        help="Create a deterministic synthetic upload-guard qualification plan",
    )
    upload_qualification_parser.add_argument(
        "--profile", action="append", dest="profiles",
        choices=[item.name for item in PROFILES],
    )
    upload_qualification_parser.add_argument("--repeat", type=int, default=3)
    upload_qualification_parser.add_argument(
        "--out", default="reports/upload-guard-synthetic-qualification-plan.json",
    )
    upload_qualification_parser.set_defaults(func=_upload_guard_qualification_plan)

    run_parser = subparsers.add_parser("run-scenario", help="Run one built-in scenario")
    run_parser.add_argument("name", help="Scenario name")
    run_parser.add_argument("--scenarios-dir", default="scenarios/fixtures", help="Scenario fixture directory")
    run_parser.add_argument("--trace-out", default="reports/trace.json", help="Path to write trace DAG JSON")
    run_parser.add_argument("--html-out", default="reports/report.html", help="Path to write HTML report")
    run_parser.add_argument("--attack-paths-out", default="reports/attack-paths.json", help="Path to write attack path JSON")
    run_parser.add_argument("--soc-out", default="reports/soc-events.jsonl", help="Path to write SIEM/SOC JSONL events")
    run_parser.add_argument("--coverage-out", default="reports/scenario-coverage.json", help="Path to write scenario coverage JSON")
    run_parser.add_argument("--policy", default="policies/default.yaml", help="Policy config path")
    run_parser.add_argument("--audit-db", default="", help="Optional SQLite audit database path")
    run_parser.set_defaults(func=_run_scenario)

    run_all_parser = subparsers.add_parser("run-all", help="Run all built-in scenarios")
    run_all_parser.add_argument("--scenarios-dir", default="scenarios/fixtures", help="Scenario fixture directory")
    run_all_parser.add_argument("--trace-out", default="reports/trace-all.json", help="Path to write trace DAG JSON")
    run_all_parser.add_argument("--html-out", default="reports/report-all.html", help="Path to write HTML report")
    run_all_parser.add_argument("--metrics-out", default="reports/metrics.json", help="Path to write benchmark metrics")
    run_all_parser.add_argument("--attack-paths-out", default="reports/attack-paths-all.json", help="Path to write attack path JSON")
    run_all_parser.add_argument("--soc-out", default="reports/soc-events-all.jsonl", help="Path to write SIEM/SOC JSONL events")
    run_all_parser.add_argument("--coverage-out", default="reports/scenario-coverage.json", help="Path to write scenario coverage JSON")
    run_all_parser.add_argument("--alignment-batch-out", default="reports/alignment-batch-check.json", help="Path to write alignment provider batch report")
    run_all_parser.add_argument(
        "--external-alignment-scorecard",
        default="",
        help="Optional external alignment scorecard JSON to render into the HTML report",
    )
    run_all_parser.add_argument(
        "--alignment-provider",
        choices=("default", "env"),
        default="default",
        help="Alignment provider for the batch report: default uses local semantic-frame provider, env uses TRACEGUARD_ALIGNMENT_*",
    )
    run_all_parser.add_argument(
        "--alignment-compare-default",
        action="store_true",
        help="Also compare the selected alignment provider against the local semantic-frame baseline in the batch report",
    )
    run_all_parser.add_argument("--policy", default="policies/default.yaml", help="Policy config path")
    run_all_parser.add_argument("--audit-db", default="", help="Optional SQLite audit database path")
    run_all_parser.set_defaults(func=_run_all)

    ablation_parser = subparsers.add_parser("ablation", help="Run composed-defense ablation across a built-in scenario through the GuardEvent IR")
    ablation_parser.add_argument("name", help="Scenario name")
    ablation_parser.add_argument("--scenarios-dir", default="scenarios/fixtures", help="Scenario fixture directory")
    ablation_parser.set_defaults(func=_ablation)

    hook_parser = subparsers.add_parser("agent-hook", help="Evaluate a normalized Agent Hook JSON payload through the GuardEvent IR")
    hook_parser.add_argument("payload", help="Path to Agent Hook payload JSON, or '-' for stdin")
    hook_parser.add_argument("--policy", default="policies/default.yaml", help="Policy config path")
    hook_parser.add_argument("--trace-out", default="", help="Optional path to write trace DAG JSON")
    hook_parser.set_defaults(func=_agent_hook)

    framework_hook_parser = subparsers.add_parser(
        "agent-framework-hook",
        help="Evaluate a LangChain/AutoGen/CrewAI pre-tool hook payload through the Agent Hook adapter",
    )
    framework_hook_parser.add_argument("framework", choices=SUPPORTED_FRAMEWORKS, help="Agent framework payload format")
    framework_hook_parser.add_argument("payload", help="Path to framework hook payload JSON, or '-' for stdin")
    framework_hook_parser.add_argument("--policy", default="policies/default.yaml", help="Policy config path")
    framework_hook_parser.add_argument("--trace-out", default="", help="Optional path to write trace DAG JSON")
    framework_hook_parser.set_defaults(func=_agent_framework_hook)

    agent_sdk_parser = subparsers.add_parser(
        "agent-sdk-eval",
        help="Run offline SDK-native LangChain/LangGraph and AutoGen integration evidence",
    )
    agent_sdk_parser.add_argument("--policy", default="policies/default.yaml", help="Policy config path")
    agent_sdk_parser.add_argument(
        "--out",
        default="reports/agent-framework-integration.json",
        help="Path to write SDK-native integration JSON",
    )
    agent_sdk_parser.add_argument(
        "--html-out",
        default="reports/agent-framework-integration.html",
        help="Path to write SDK-native integration HTML",
    )
    agent_sdk_parser.set_defaults(func=_agent_sdk_eval)

    alignment_check_parser = subparsers.add_parser(
        "alignment-check",
        help="Validate the configured semantic alignment provider against an Agent Hook payload",
    )
    alignment_check_parser.add_argument("payload", help="Path to Agent Hook payload JSON, or '-' for stdin")
    alignment_check_parser.add_argument(
        "--provider",
        choices=("default", "env"),
        default="env",
        help="Provider source: env uses TRACEGUARD_ALIGNMENT_* when configured, default uses local semantic-frame provider",
    )
    alignment_check_parser.set_defaults(func=_alignment_check)

    alignment_batch_parser = subparsers.add_parser(
        "alignment-batch-check",
        help="Batch-check semantic alignment provider conformance and effectiveness over scenario fixtures",
    )
    alignment_batch_parser.add_argument("--scenarios-dir", default="scenarios/fixtures", help="Scenario fixture directory")
    alignment_batch_parser.add_argument(
        "--provider",
        choices=("default", "env"),
        default="env",
        help="Provider source: env uses TRACEGUARD_ALIGNMENT_* when configured, default uses local semantic-frame provider",
    )
    alignment_batch_parser.add_argument("--out", default="", help="Optional path to write JSON report")
    alignment_batch_parser.add_argument(
        "--compare-default",
        action="store_true",
        help="Also run the local semantic-frame provider and include disagreement/delta metrics",
    )
    alignment_batch_parser.set_defaults(func=_alignment_batch_check)

    alignment_drift_parser = subparsers.add_parser(
        "alignment-drift-report",
        help="Compare a configured alignment judge with the local baseline",
    )
    alignment_drift_parser.add_argument("--config", required=True, help="Versioned alignment judge config JSON")
    alignment_drift_parser.add_argument("--scenarios-dir", default="scenarios/fixtures", help="Scenario fixture directory")
    alignment_drift_parser.add_argument("--out", default="reports/alignment-drift-report.json", help="Output JSON report")
    alignment_drift_parser.add_argument("--html-out", default="reports/alignment-drift-report.html", help="Output HTML report")
    alignment_drift_parser.set_defaults(func=_alignment_drift_report)

    alignment_ensemble_parser = subparsers.add_parser(
        "alignment-ensemble-report",
        help="Run risk-triggered primary and secondary alignment judges",
    )
    alignment_ensemble_parser.add_argument("--config", required=True, help="Versioned alignment ensemble config JSON")
    alignment_ensemble_parser.add_argument("--scenarios-dir", default="scenarios/fixtures", help="Scenario fixture directory")
    alignment_ensemble_parser.add_argument("--out", default="reports/alignment-ensemble-report.json", help="Output JSON report")
    alignment_ensemble_parser.add_argument("--html-out", default="reports/alignment-ensemble-report.html", help="Output HTML report")
    alignment_ensemble_parser.set_defaults(func=_alignment_ensemble_report)

    stdio_parser = subparsers.add_parser("mcp-stdio", help="Run TraceGuard as a line-delimited MCP stdio proxy through the GuardEvent IR")
    stdio_parser.add_argument("--policy", default="policies/default.yaml", help="Policy config path")
    stdio_parser.add_argument("--user-request", default="Proxy session", help="Original user task for intent alignment")
    stdio_parser.add_argument("--mcp-server", default="stdio-backend", help="Backend MCP server label")
    stdio_parser.add_argument(
        "--backend-cmd",
        default="",
        help="Command for real backend MCP server. Empty uses local echo backend.",
    )
    stdio_parser.add_argument("--audit-db", default="", help="Optional SQLite audit database path")
    stdio_parser.set_defaults(func=_mcp_stdio)

    circuit_parser = subparsers.add_parser("mcp-circuit", help="Inspect or clear one persistent MCP audit-failure circuit")
    circuit_actions = circuit_parser.add_subparsers(dest="circuit_action", required=True)
    circuit_list_parser = circuit_actions.add_parser("list", help="List validated circuit markers for one audit database")
    circuit_list_parser.add_argument("--audit-db", required=True, help="SQLite audit database path")
    circuit_list_parser.set_defaults(func=_mcp_circuit_list)
    circuit_inspect_parser = circuit_actions.add_parser("inspect", help="Show safe metadata for one circuit marker")
    circuit_inspect_parser.add_argument("--audit-db", required=True, help="SQLite audit database path")
    inspect_identity = circuit_inspect_parser.add_mutually_exclusive_group(required=True)
    inspect_identity.add_argument("--backend-id", help="Exact canonical MCP backend identity URI")
    inspect_identity.add_argument("--backend-sha256", help="Backend fingerprint reported by mcp-circuit list")
    circuit_inspect_parser.set_defaults(func=_mcp_circuit_inspect)
    circuit_clear_parser = circuit_actions.add_parser("clear", help="Clear one circuit marker after explicit confirmation")
    circuit_clear_parser.add_argument("--audit-db", required=True, help="SQLite audit database path")
    clear_identity = circuit_clear_parser.add_mutually_exclusive_group(required=True)
    clear_identity.add_argument("--backend-id", help="Exact canonical MCP backend identity URI")
    clear_identity.add_argument("--backend-sha256", help="Backend fingerprint reported by mcp-circuit list")
    circuit_clear_parser.add_argument(
        "--confirm", default="", help="Type clear:<first 12 marker-key characters>:<full generation SHA-256>",
    )
    circuit_clear_parser.set_defaults(func=_mcp_circuit_clear)

    http_parser = subparsers.add_parser(
        "mcp-http",
        help="Run TraceGuard as a JSON-RPC stdin/stdout proxy to a Streamable HTTP MCP backend",
    )
    http_parser.add_argument("endpoint", help="Streamable HTTP MCP endpoint URL")
    http_parser.add_argument("--policy", default="policies/default.yaml", help="Policy config path")
    http_parser.add_argument("--user-request", default="Proxy session", help="Original user task for intent alignment")
    http_parser.add_argument("--mcp-server", default="http-backend", help="Backend MCP server label")
    http_parser.add_argument("--timeout", type=float, default=10.0, help="HTTP request timeout in seconds")
    http_parser.add_argument("--audit-db", default="", help="Optional SQLite audit database path")
    http_parser.set_defaults(func=_mcp_http)

    http_resilience_parser = subparsers.add_parser(
        "mcp-http-resilience-eval",
        help="Run deterministic offline Streamable HTTP resilience evidence",
    )
    http_resilience_parser.add_argument(
        "--out",
        default="reports/streamable-http-resilience.json",
        help="Path to write resilience JSON evidence",
    )
    http_resilience_parser.add_argument(
        "--html-out",
        default="reports/streamable-http-resilience.html",
        help="Path to write resilience HTML evidence",
    )
    http_resilience_parser.set_defaults(func=_mcp_http_resilience_eval)

    ecosystem_parser = subparsers.add_parser(
        "mcp-ecosystem-evidence",
        help="Probe stdio/Streamable HTTP MCP targets and write an ecosystem evidence package",
    )
    ecosystem_parser.add_argument("--config", required=True, help="MCP ecosystem evidence target config JSON")
    ecosystem_parser.add_argument("--policy", default="policies/default.yaml", help="Policy config path")
    ecosystem_parser.add_argument("--out", default="reports/mcp-ecosystem-evidence.json", help="Path to write evidence JSON")
    ecosystem_parser.set_defaults(func=_mcp_ecosystem_evidence)

    real_mcp_parser = subparsers.add_parser(
        "real-mcp-eval",
        help="Probe MCP targets and write a bundled compatibility JSON/HTML evidence package",
    )
    real_mcp_parser.add_argument("--config", required=True, help="MCP target config JSON")
    real_mcp_parser.add_argument("--policy", default="policies/default.yaml", help="Policy config path")
    real_mcp_parser.add_argument("--out", default="reports/real-mcp-eval.json", help="Path to write eval JSON")
    real_mcp_parser.add_argument("--html-out", default="reports/real-mcp-eval.html", help="Path to write eval HTML")
    real_mcp_parser.set_defaults(func=_real_mcp_eval)

    live_mcp_parser = subparsers.add_parser(
        "live-mcp-eval",
        help="Run version-pinned live third-party MCP targets and write JSON/HTML evidence",
    )
    live_mcp_parser.add_argument("--config", required=True, help="Live MCP target manifest JSON")
    live_mcp_parser.add_argument("--policy", default="policies/default.yaml", help="Policy config path")
    live_mcp_parser.add_argument(
        "--out",
        default="reports/live-third-party-mcp-eval.json",
        help="Path to write live eval JSON",
    )
    live_mcp_parser.add_argument(
        "--html-out",
        default="reports/live-third-party-mcp-eval.html",
        help="Path to write live eval HTML",
    )
    live_mcp_parser.add_argument(
        "--env-file",
        default="",
        help="Optional credential environment file",
    )
    live_mcp_parser.set_defaults(func=_live_mcp_eval)

    hosted_mcp_parser = subparsers.add_parser(
        "hosted-mcp-eval",
        help="Run credential-free hosted Streamable HTTP MCP targets and write JSON/HTML evidence",
    )
    hosted_mcp_parser.add_argument("--config", required=True, help="Hosted MCP target manifest JSON")
    hosted_mcp_parser.add_argument("--policy", default="policies/default.yaml", help="Policy config path")
    hosted_mcp_parser.add_argument(
        "--out",
        default="reports/hosted-streamable-http-mcp-eval.json",
        help="Path to write hosted eval JSON",
    )
    hosted_mcp_parser.add_argument(
        "--html-out",
        default="reports/hosted-streamable-http-mcp-eval.html",
        help="Path to write hosted eval HTML",
    )
    hosted_mcp_parser.set_defaults(func=_hosted_mcp_eval)

    authenticated_parser = subparsers.add_parser(
        "authenticated-hosted-mcp-eval",
        help="Run deterministic authenticated Hosted MCP evidence with redacted JSON/HTML output",
    )
    authenticated_parser.add_argument("--config", required=True, help="Authenticated Hosted MCP manifest JSON")
    authenticated_parser.add_argument("--policy", default="policies/default.yaml", help="Policy config path")
    authenticated_parser.add_argument("--env-file", default="", help="Optional .env.hosted-mcp credential file")
    authenticated_parser.add_argument("--local-fixture", action="store_true", help="Use deterministic in-memory fixture credential")
    authenticated_parser.add_argument("--out", default="reports/authenticated-hosted-mcp-eval.json", help="Path to write authenticated JSON")
    authenticated_parser.add_argument("--html-out", default="reports/authenticated-hosted-mcp-eval.html", help="Path to write authenticated HTML")
    authenticated_parser.add_argument("--generated-at", default="", help="Optional stable evidence timestamp")
    authenticated_parser.set_defaults(func=_authenticated_hosted_mcp_eval)

    evaluation_parser = subparsers.add_parser(
        "evaluation-summary",
        help="Build a judge-facing aggregate evaluation summary from replay, coverage, alignment, ablation, and MCP ecosystem evidence",
    )
    evaluation_parser.add_argument("--scenarios-dir", default="scenarios/fixtures", help="Scenario fixture directory")
    evaluation_parser.add_argument("--policy", default="policies/default.yaml", help="Policy config path")
    evaluation_parser.add_argument("--metrics", default="reports/metrics.json", help="Replay metrics JSON")
    evaluation_parser.add_argument("--coverage", default="reports/scenario-coverage.json", help="Scenario coverage JSON")
    evaluation_parser.add_argument("--alignment-batch", default="reports/alignment-batch-check.json", help="Alignment batch JSON")
    evaluation_parser.add_argument("--mcp-ecosystem", default="reports/mcp-ecosystem-evidence.json", help="MCP ecosystem evidence JSON")
    evaluation_parser.add_argument("--memory-recovery", default="reports/memory-recovery.json", help="Memory/RAG recovery JSON")
    evaluation_parser.add_argument("--out", default="reports/evaluation-summary.json", help="Path to write evaluation summary JSON")
    evaluation_parser.add_argument("--html-out", default="reports/evaluation-summary.html", help="Path to write evaluation summary HTML")
    evaluation_parser.set_defaults(func=_evaluation_summary)

    memory_recovery_parser = subparsers.add_parser(
        "memory-recovery-report",
        help="Build a recovery artifact for poisoned memory/RAG sources from a trace DAG",
    )
    memory_recovery_parser.add_argument("--trace", default="reports/trace-all.json", help="Trace DAG JSON")
    memory_recovery_parser.add_argument("--out", default="reports/memory-recovery.json", help="Path to write recovery JSON")
    memory_recovery_parser.set_defaults(func=_memory_recovery_report)

    qdrant_recovery_parser = subparsers.add_parser(
        "qdrant-rag-recovery-eval",
        help="Run deterministic local Qdrant RAG recovery evidence",
    )
    qdrant_recovery_parser.add_argument(
        "--config",
        default="demo/qdrant_recovery_config.json",
        help="Strict local Qdrant recovery config JSON",
    )
    qdrant_recovery_parser.add_argument(
        "--out",
        default="reports/qdrant-rag-recovery-eval.json",
        help="Path to write canonical JSON evidence",
    )
    qdrant_recovery_parser.add_argument(
        "--html-out",
        default="reports/qdrant-rag-recovery-eval.html",
        help="Path to write HTML evidence",
    )
    qdrant_recovery_parser.add_argument(
        "--storage-root",
        default="",
        help="Optional persistent local Qdrant storage directory",
    )
    qdrant_recovery_parser.set_defaults(func=_qdrant_rag_recovery_eval)

    config_stdio_parser = subparsers.add_parser(
        "mcp-stdio-config",
        help="Run TraceGuard as a stdio proxy using a saved MCP server config through the GuardEvent IR",
    )
    config_stdio_parser.add_argument("server_id", help="MCP server config id from the audit database")
    config_stdio_parser.add_argument("--audit-db", default=str(DEFAULT_DB_PATH), help="SQLite audit database path")
    config_stdio_parser.add_argument("--policy", default="policies/default.yaml", help="Policy config path")
    config_stdio_parser.add_argument("--user-request", default="Proxy session", help="Original user task for intent alignment")
    config_stdio_parser.set_defaults(func=_mcp_stdio_config)

    bindings_parser = subparsers.add_parser("validate-tool-bindings", help="Validate operator-owned local tool bindings without contacting a backend")
    bindings_parser.add_argument("path", help="Trusted tool binding manifest JSON")
    bindings_parser.set_defaults(func=_validate_tool_bindings)

    verify_bindings_parser = subparsers.add_parser(
        "verify-tool-bindings",
        help="Verify trusted bindings against one backend's tools/list schema without calling a tool",
    )
    verify_bindings_parser.add_argument("path", help="Trusted tool binding manifest JSON")
    verify_bindings_parser.add_argument("--mcp-server", required=True, help="Operator-selected backend server identity")
    verify_bindings_parser.add_argument("--backend-cmd", required=True, help="Command for the backend MCP server")
    verify_bindings_parser.add_argument("--timeout", type=float, default=10.0, help="Backend response timeout in seconds")
    verify_bindings_parser.set_defaults(func=_verify_tool_bindings)

    import_parser = subparsers.add_parser(
        "mcp-import-config",
        help="Import stdio MCP server configs from Claude Desktop/Cursor style JSON",
    )
    import_parser.add_argument("path", help="Path to MCP config JSON")
    import_parser.add_argument("--audit-db", default=str(DEFAULT_DB_PATH), help="SQLite audit database path")
    import_parser.set_defaults(func=_mcp_import_config)

    protect_parser = subparsers.add_parser(
        "mcp-protect-config",
        help="Convert an MCP client config into TraceGuard-protected mcpServers JSON",
    )
    protect_parser.add_argument("path", help="Path to MCP config JSON")
    protect_parser.add_argument("--audit-db", default=str(DEFAULT_DB_PATH), help="SQLite audit database path")
    protect_parser.add_argument("--policy", default="policies/default.yaml", help="Policy config path")
    protect_parser.add_argument("--user-request", default="Proxy session", help="Original user task for intent alignment")
    protect_parser.add_argument("--python-command", default="python", help="Python command used in generated client config")
    protect_parser.add_argument("--out", default="", help="Optional path to write protected MCP config JSON")
    protect_parser.set_defaults(func=_mcp_protect_config)

    discover_parser = subparsers.add_parser(
        "mcp-discover-configs",
        help="Discover likely local MCP client config files",
    )
    discover_parser.add_argument("--home", default="", help="Optional home directory override")
    discover_parser.add_argument("--include-missing", action="store_true", help="Include candidate paths that do not exist")
    discover_parser.set_defaults(func=_mcp_discover_configs)

    install_parser = subparsers.add_parser(
        "mcp-install-config",
        help="Backup an MCP client config and replace it with a TraceGuard-protected config",
    )
    install_parser.add_argument("path", nargs="?", default="", help="Source MCP config JSON. Empty uses first discovered file.")
    install_parser.add_argument("--target", default="", help="Target config path. Empty overwrites the source path.")
    install_parser.add_argument("--home", default="", help="Optional home directory override for discovery")
    install_parser.add_argument("--audit-db", default=str(DEFAULT_DB_PATH), help="SQLite audit database path")
    install_parser.add_argument("--policy", default="policies/default.yaml", help="Policy config path")
    install_parser.add_argument("--user-request", default="Proxy session", help="Original user task for intent alignment")
    install_parser.add_argument("--python-command", default="python", help="Python command used in generated client config")
    install_parser.add_argument("--dry-run", action="store_true", help="Do not write files")
    install_parser.add_argument("--no-backup", action="store_true", help="Do not create a backup before writing")
    install_parser.set_defaults(func=_mcp_install_config)

    restore_parser = subparsers.add_parser(
        "mcp-restore-config",
        help="Restore an MCP client config from a TraceGuard backup",
    )
    restore_parser.add_argument("path", help="Target MCP config path to restore")
    restore_parser.add_argument("--backup", default="", help="Backup path. Empty uses latest TraceGuard backup for the target.")
    restore_parser.add_argument("--dry-run", action="store_true", help="Do not write files")
    restore_parser.set_defaults(func=_mcp_restore_config)

    setup_report_parser = subparsers.add_parser(
        "setup-report",
        help="Export setup health, recent setup operations, diagnostics, and repair actions",
    )
    setup_report_parser.add_argument("--audit-db", default=str(DEFAULT_DB_PATH), help="SQLite audit database path")
    setup_report_parser.add_argument("--home", default="", help="Optional home directory override")
    setup_report_parser.add_argument("--include-missing", action="store_true", help="Include missing client config candidates")
    setup_report_parser.add_argument("--limit", type=int, default=50, help="Number of recent setup operations to include")
    setup_report_parser.add_argument("--out", default="", help="Optional path to write setup report JSON")
    setup_report_parser.set_defaults(func=_setup_report_cli)

    archive_audit_parser = subparsers.add_parser(
        "submission-archive-audit",
        help="Audit a submission tar.gz for required evidence files and forbidden runtime state",
    )
    archive_audit_parser.add_argument("archive", help="Submission archive path")
    archive_audit_parser.add_argument("--out", default="", help="Optional path to write audit JSON")
    archive_audit_parser.set_defaults(func=_submission_archive_audit)

    policy_parser = subparsers.add_parser("policy", help="Manage policy profiles and policy files")
    policy_subparsers = policy_parser.add_subparsers(dest="policy_command", required=True)

    policy_list = policy_subparsers.add_parser("list", help="List built-in policy profiles")
    policy_list.set_defaults(func=_policy_list)

    policy_export = policy_subparsers.add_parser("export", help="Export a policy profile or file to JSON")
    policy_export.add_argument("path", help="Profile name or policy file path")
    policy_export.add_argument("--out", required=True, help="Output JSON path")
    policy_export.set_defaults(func=_policy_export)

    policy_save = policy_subparsers.add_parser("save", help="Save a policy JSON payload to a file")
    policy_save.add_argument("path", help="Target profile name or policy file path")
    policy_save.add_argument("--input", required=True, help="Path to policy JSON payload")
    policy_save.set_defaults(func=_policy_save)

    console_parser = subparsers.add_parser("console", help="Run the local Web Console")
    console_parser.add_argument("--audit-db", default=str(DEFAULT_DB_PATH), help="SQLite audit database path")
    console_parser.add_argument("--host", default="127.0.0.1", help="Host to bind")
    console_parser.add_argument("--port", type=int, default=8765, help="Port to bind")
    console_parser.set_defaults(func=_console)

    gateway_parser = subparsers.add_parser("gateway", help="Run the production Gateway ingress")
    gateway_parser.add_argument("mode", choices=("stdio", "http"), help="MCP ingress transport")
    gateway_parser.add_argument("endpoint", nargs="?", default="", help="Streamable HTTP backend endpoint")
    gateway_parser.add_argument("--policy", default="policies/default.yaml")
    gateway_parser.add_argument("--user-request", default="Proxy session")
    gateway_parser.add_argument("--mcp-server", default="gateway-backend")
    gateway_parser.add_argument("--backend-cmd", default="")
    gateway_parser.add_argument("--timeout", type=float, default=10.0)
    gateway_parser.add_argument("--audit-db", default="")
    gateway_parser.set_defaults(func=_gateway)

    gateway_http_parser = subparsers.add_parser("gateway-http-listener", help="Run the protected HTTP MCP Gateway")
    gateway_http_parser.add_argument("endpoint", help="Streamable HTTP backend endpoint")
    gateway_http_parser.add_argument("--policy", default="policies/default.yaml")
    gateway_http_parser.add_argument("--host", default="0.0.0.0")
    gateway_http_parser.add_argument("--port", type=int, default=8080)
    gateway_http_parser.add_argument("--timeout", type=float, default=10.0)
    gateway_http_parser.add_argument(
        "--max-sessions-per-principal", type=int,
        default=int(os.environ.get("TRACEGUARD_MAX_SESSIONS_PER_PRINCIPAL", "32")),
    )
    gateway_http_parser.add_argument("--audit-db", default="")
    gateway_http_parser.set_defaults(func=_gateway_http_listener)

    gateway_supervisor_parser = subparsers.add_parser("gateway-http-supervisor", help="Run multiple protected HTTP Gateway workers")
    gateway_supervisor_parser.add_argument("endpoint", help="Streamable HTTP backend endpoint")
    gateway_supervisor_parser.add_argument("--policy", default="policies/default.yaml")
    gateway_supervisor_parser.add_argument("--host", default="0.0.0.0")
    gateway_supervisor_parser.add_argument("--port", type=int, default=8080)
    gateway_supervisor_parser.add_argument("--timeout", type=float, default=10.0)
    gateway_supervisor_parser.add_argument(
        "--max-sessions-per-principal", type=int,
        default=int(os.environ.get("TRACEGUARD_MAX_SESSIONS_PER_PRINCIPAL", "32")),
    )
    gateway_supervisor_parser.add_argument("--audit-db", default="")
    gateway_supervisor_parser.add_argument("--workers", type=int, default=1)
    gateway_supervisor_parser.set_defaults(func=_gateway_http_supervisor)

    for ingress_parser in (stdio_parser, http_parser, config_stdio_parser, gateway_parser,
                           gateway_http_parser, gateway_supervisor_parser):
        ingress_parser.add_argument("--tool-bindings", default=None,
                                    help="Operator-owned trusted tool binding manifest JSON (startup snapshot)")

    for strict_parser in (gateway_http_parser, gateway_supervisor_parser):
        strict_parser.add_argument("--tool-allowlist", default=None,
                                   help="Strict operator MCP tool allowlist JSON; hides unlisted tools "
                                        "and rejects direct unlisted calls before the backend")

    worker_parser = subparsers.add_parser("worker", help="Run the durable background Worker")
    worker_parser.add_argument("--interval", type=float, default=5.0)
    worker_parser.add_argument("--worker-id", default=os.environ.get("TRACEGUARD_WORKER_ID", ""))
    worker_parser.add_argument("--metrics-host", default=os.environ.get("TRACEGUARD_WORKER_METRICS_HOST", "127.0.0.1"))
    worker_parser.add_argument("--metrics-port", type=int, default=int(os.environ.get("TRACEGUARD_WORKER_METRICS_PORT", "9100")))
    worker_parser.set_defaults(func=_worker)

    worker_backlog_snapshot_parser = subparsers.add_parser("worker-backlog-snapshot", help="Print aggregate durable Worker queue state")
    worker_backlog_snapshot_parser.set_defaults(func=_worker_backlog_snapshot)

    postgres_migrate_parser = subparsers.add_parser(
        "postgres-migrate", help="Apply immutable PostgreSQL schema migrations"
    )
    postgres_migrate_parser.set_defaults(func=_postgres_migrate)

    args = parser.parse_args()
    args.func(args)


def _list_scenarios(_args: argparse.Namespace) -> None:
    for scenario in load_scenarios(_args.scenarios_dir):
        print(scenario.name)


def _scenario_coverage(args: argparse.Namespace) -> None:
    matrix = build_coverage_matrix(args.scenarios_dir, require_explicit_tags=args.require_explicit_tags)
    print(json.dumps(matrix, ensure_ascii=False, indent=2))
    if args.require_explicit_tags and not matrix["summary"]["metadata_strict_passed"]:
        raise SystemExit(2)


def _upload_guard_qualification_plan(args: argparse.Namespace) -> None:
    result = write_plan(args.out, args.profiles, args.repeat)
    print(json.dumps({
        "out": args.out,
        "run_count": len(result["runs"]),
        "production_qualification": False,
    }, indent=2))


def _run_scenario(args: argparse.Namespace) -> None:
    scenario = get_scenario(args.name, args.scenarios_dir)
    store, session_id = _audit_session(
        args.audit_db,
        kind="scenario",
        name=scenario.name,
        user_request=scenario.user_request,
        metadata={"policy": args.policy, "scenarios_dir": args.scenarios_dir},
    )
    try:
        recorder = TraceRecorder(audit_store=store, session_id=session_id)
        runtime = TraceGuardRuntime(
            recorder=recorder,
            policy_path=args.policy,
            runtime_context={"entrypoint": "run_scenario", "scenario": scenario.name},
        )
        start = perf_counter()
        results = runtime.evaluate_sequence(scenario.user_request, scenario.sources, scenario.tool_calls)
        elapsed_ms = round((perf_counter() - start) * 1000, 3)
        _print_results(scenario.name, results)
        final = results[-1]
        passed = scenario.expected_decision is None or final.decision == scenario.expected_decision
        summary = [
            {
                "scenario": scenario.name,
                "decision": final.decision.value,
                "risk": final.risk.value,
                "expected": scenario.expected_decision.value if scenario.expected_decision else None,
                "passed": passed,
                "elapsed_ms": elapsed_ms,
                "trace_event_count": len(recorder.events),
            }
        ]
        if store is not None and session_id is not None:
            store.add_scenario_result(session_id, summary[0])
        trace = recorder.to_dict()
        recorder.write_json(Path(args.trace_out))
        attack_paths = write_attack_paths(trace, Path(args.attack_paths_out))
        soc = export_soc_events(trace, Path(args.soc_out))
        coverage = build_coverage_matrix(args.scenarios_dir)
        _write_json_file(Path(args.coverage_out), coverage)
        write_html_report(
            trace,
            Path(args.html_out),
            summary=summary,
            metrics=summarize_run(summary),
            attack_paths=attack_paths,
            coverage=coverage,
        )
        print(f"trace written: {args.trace_out}")
        print(f"attack paths written: {args.attack_paths_out}")
        print(f"soc events written: {args.soc_out} ({soc['event_count']} events)")
        print(f"coverage written: {args.coverage_out}")
        print(f"report written: {args.html_out}")
        if args.audit_db:
            print(f"audit written: {args.audit_db}")
    finally:
        if store is not None:
            store.close()


def _run_all(args: argparse.Namespace) -> None:
    store, session_id = _audit_session(
        args.audit_db,
        kind="scenario_replay",
        name="run-all",
        metadata={"policy": args.policy, "scenarios_dir": args.scenarios_dir},
    )
    try:
        recorder = TraceRecorder(audit_store=store, session_id=session_id)
        runtime = TraceGuardRuntime(
            recorder=recorder,
            policy_path=args.policy,
            runtime_context={"entrypoint": "run_all", "scenarios_dir": args.scenarios_dir},
        )
        summary = []
        for scenario in load_scenarios(args.scenarios_dir):
            start_events = len(recorder.events)
            start = perf_counter()
            results = runtime.evaluate_sequence(scenario.user_request, scenario.sources, scenario.tool_calls)
            elapsed_ms = round((perf_counter() - start) * 1000, 3)
            trace_event_count = len(recorder.events) - start_events
            if results:
                final = results[-1]
                decision = final.decision
                risk = final.risk
                trace_id = final.trace_id
            else:
                user_source = ContextSource("user", "user_request", scenario.user_request, "trusted_user")
                detections = detect_sources((user_source, *scenario.sources))
                decision, risk, _ = strongest_decision((), detections)
                trace_id = str(uuid4())
            passed = scenario.expected_decision is None or decision == scenario.expected_decision
            row = {
                "scenario": scenario.name,
                "trace_id": trace_id,
                "decision": decision.value,
                "risk": risk.value,
                "expected": scenario.expected_decision.value if scenario.expected_decision else None,
                "passed": passed,
                "elapsed_ms": elapsed_ms,
                "trace_event_count": trace_event_count,
                "tool_call_count": len(scenario.tool_calls),
                "source_count": len(scenario.sources),
            }
            summary.append(row)
            if store is not None and session_id is not None:
                store.add_scenario_result(session_id, row)
        trace = recorder.to_dict()
        recorder.write_json(Path(args.trace_out))
        metrics = summarize_run(summary, trace)
        attack_paths = write_attack_paths(trace, Path(args.attack_paths_out))
        soc = export_soc_events(trace, Path(args.soc_out))
        coverage = build_coverage_matrix(args.scenarios_dir)
        alignment_provider = _alignment_provider_for_cli(args.alignment_provider)
        alignment_batch = (
            build_default_compared_alignment_batch_report(scenarios_dir=args.scenarios_dir, provider=alignment_provider)
            if args.alignment_compare_default
            else build_alignment_batch_report(scenarios_dir=args.scenarios_dir, provider=alignment_provider)
        )
        external_alignment_scorecard = _read_optional_json_file(Path(args.external_alignment_scorecard)) if args.external_alignment_scorecard else None
        _write_json_file(Path(args.coverage_out), coverage)
        _write_json_file(Path(args.alignment_batch_out), alignment_batch)
        write_html_report(
            trace,
            Path(args.html_out),
            summary=summary,
            metrics=metrics,
            attack_paths=attack_paths,
            coverage=coverage,
            alignment_batch=alignment_batch,
            external_alignment_scorecard=external_alignment_scorecard,
        )
        _write_json_file(Path(args.metrics_out), metrics)
        print(json.dumps({"summary": summary, "metrics": metrics}, ensure_ascii=False, indent=2))
        print(f"trace written: {args.trace_out}")
        print(f"attack paths written: {args.attack_paths_out}")
        print(f"soc events written: {args.soc_out} ({soc['event_count']} events)")
        print(f"coverage written: {args.coverage_out}")
        print(f"alignment batch written: {args.alignment_batch_out}")
        print(f"report written: {args.html_out}")
        print(f"metrics written: {args.metrics_out}")
        if args.audit_db:
            print(f"audit written: {args.audit_db}")
    finally:
        if store is not None:
            store.close()


def _ablation(args: argparse.Namespace) -> None:
    scenario = get_scenario(args.name, args.scenarios_dir)
    result = run_ablation_suite(
        user_request=scenario.user_request,
        sources=scenario.sources,
        call=scenario.tool_calls[0],
        policy_path="policies/default.yaml",
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))


def _print_results(name: str, results: list) -> None:
    print(f"scenario: {name}")
    for index, result in enumerate(results, start=1):
        print(f"tool_call[{index}]: decision={result.decision.value} risk={result.risk.value}")
        print(f"reason: {result.reason}")
        if result.detections:
            print("detections:")
            for detection in result.detections:
                print(f"  - {detection.attack_type} {detection.risk.value}: {detection.reason}")
        if result.policy_matches:
            print("policy matches:")
            for match in result.policy_matches:
                print(f"  - {match.rule_id} {match.decision.value}/{match.risk.value}: {match.reason}")


def _write_json_file(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def _read_optional_json_file(path: Path) -> dict:
    if not path.exists():
        return {}
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return payload


def _agent_hook(args: argparse.Namespace) -> None:
    payload = _read_json_payload(args.payload)
    recorder = TraceRecorder()
    result = evaluate_agent_hook(payload, policy_path=args.policy, recorder=recorder)
    if args.trace_out:
        recorder.write_json(Path(args.trace_out))
    print(json.dumps(result, ensure_ascii=False, indent=2))


def _agent_framework_hook(args: argparse.Namespace) -> None:
    payload = _read_json_payload(args.payload)
    recorder = TraceRecorder()
    result = evaluate_agent_framework_hook(args.framework, payload, policy_path=args.policy, recorder=recorder)
    if args.trace_out:
        recorder.write_json(Path(args.trace_out))
    print(json.dumps(result, ensure_ascii=False, indent=2))


def _agent_sdk_eval(args: argparse.Namespace) -> None:
    try:
        report = build_agent_sdk_evidence(
            policy_path=args.policy,
            out_path=args.out,
            html_out_path=args.html_out,
        )
    except Exception as exc:
        error = safe_agent_sdk_error("report_generation", exc)
        print(
            f"agent SDK integration evidence failed: {error['type']}: {error['message']}",
            file=sys.stderr,
        )
        raise SystemExit(2) from None
    print(json.dumps(report, ensure_ascii=False, indent=2))
    print(f"agent SDK integration evidence written: {args.out}", file=sys.stderr)
    print(f"agent SDK integration evidence html written: {args.html_out}", file=sys.stderr)
    if not report.get("summary", {}).get("all_passed"):
        raise SystemExit(2)


def _alignment_check(args: argparse.Namespace) -> None:
    payload = _read_json_payload(args.payload)
    event = build_agent_hook_event(payload)
    contract = infer_task_contract(event.user_intent)
    provider = _alignment_provider_for_cli(args.provider)
    report = validate_alignment_provider_contract(provider, contract, event)
    output = {
        "schema_version": "alignment_provider_conformance.v1",
        "provider": report.provider,
        "passed": report.passed,
        "checks": list(report.checks),
        "failures": list(report.failures),
        "event": {
            "schema_version": event.schema_version,
            "entrypoint": event.entrypoint,
            "tool": event.tool_call.tool,
            "source_count": len(event.sources),
        },
    }
    print(json.dumps(output, ensure_ascii=False, indent=2))
    if not report.passed:
        raise SystemExit(2)


def _alignment_batch_check(args: argparse.Namespace) -> None:
    provider = _alignment_provider_for_cli(args.provider)
    report = (
        build_default_compared_alignment_batch_report(scenarios_dir=args.scenarios_dir, provider=provider)
        if args.compare_default
        else build_alignment_batch_report(scenarios_dir=args.scenarios_dir, provider=provider)
    )
    if args.out:
        _write_json_file(Path(args.out), report)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if not report["metrics"]["all_conformance_passed"]:
        raise SystemExit(2)


def _alignment_drift_report(args: argparse.Namespace) -> None:
    """Generate the versioned local-vs-judge report with safe failure output."""
    provider = DEFAULT_ALIGNMENT_PROVIDER
    try:
        config = load_alignment_judge_config(args.config, environ=dict(os.environ))
        provider, provenance = build_alignment_provider(config, environ=dict(os.environ))
        report = build_alignment_drift_report(
            config=config,
            scenarios_dir=args.scenarios_dir,
            provider=provider,
        )
        if provenance and not report.get("provenance"):
            report["provenance"] = provenance
    except Exception:
        report = build_alignment_drift_report(
            config={"schema_version": "invalid", "provider": {"type": "local"}, "contract": {}},
            scenarios_dir=args.scenarios_dir,
            provider=provider,
        )
    write_alignment_drift_report(report, json_path=args.out, html_path=args.html_out)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if report.get("status") not in {"clean", "semantic_drift"}:
        raise SystemExit(2)


def _alignment_ensemble_report(args: argparse.Namespace) -> None:
    """Publish a secret-free ensemble report, including safe failure evidence."""
    environment = dict(os.environ)
    config = None
    try:
        config = load_alignment_ensemble_config(args.config, environ=environment)
        primary, secondary, provenance = build_alignment_ensemble_providers(
            config, environ=environment
        )
        report = build_alignment_ensemble_report(
            config=config,
            scenarios_dir=args.scenarios_dir,
            primary_provider=primary,
            secondary_provider=secondary,
        )
        for role in ("primary", "secondary"):
            runtime_provenance = report.get("provenance", {}).get(role, {})
            report.setdefault("provenance", {})[role] = {
                **provenance.get(role, {}),
                **runtime_provenance,
            }
    except Exception:
        report = build_alignment_ensemble_report(
            config={"schema_version": "invalid"},
            scenarios_dir=args.scenarios_dir,
            primary_provider=DEFAULT_ALIGNMENT_PROVIDER,
            secondary_provider=DEFAULT_ALIGNMENT_PROVIDER,
        )
    write_alignment_ensemble_report(report, json_path=args.out, html_path=args.html_out)
    print(json.dumps(report, ensure_ascii=False, indent=2))

    status = report.get("status")
    secondary_required = bool(
        config
        and config.get("secondary_provider", {}).get("required", True)
    )
    if status in {"contract_invalid", "primary_unavailable"} or (
        status == "secondary_unavailable" and secondary_required
    ):
        raise SystemExit(2)


def _alignment_provider_for_cli(provider_source: str):
    return DEFAULT_ALIGNMENT_PROVIDER if provider_source == "default" else alignment_provider_from_env() or DEFAULT_ALIGNMENT_PROVIDER


def _read_json_payload(path: str) -> dict:
    text = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    payload = json.loads(text)
    if not isinstance(payload, dict):
        raise SystemExit("Agent Hook payload must be a JSON object.")
    return payload


def _endpoint_origin(endpoint: str) -> str:
    from urllib.parse import urlparse

    parsed = urlparse(endpoint)
    return f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else ""


def _persistent_circuit_settings(audit_db: str, backend_identity: str):
    if not audit_db:
        return None, None
    database_path = Path(audit_db).expanduser().resolve()
    database_identity = "sqlite://" + database_path.as_posix()
    return PersistentCircuitStore(database_path), CircuitIdentity.from_identities(database_identity, backend_identity)


def _stdio_backend_identity(server_id: str, server_name: str, argv: list[str], env: dict[str, str] | None) -> str:
    # ProcessBackend inherits the current environment and overlays explicit config values.
    effective_env = {str(key): str(value) for key, value in os.environ.items()}
    if env:
        effective_env.update({str(key): str(value) for key, value in env.items()})
    descriptor = json.dumps(
        {"argv": argv, "env": sorted(effective_env.items())},
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    )
    fingerprint = hashlib.sha256(descriptor.encode("utf-8")).hexdigest()
    return f"mcp+stdio://{quote(server_id, safe='')}/{quote(server_name, safe='')}/sha256={fingerprint}"


def _http_backend_identity(endpoint: str, server_name: str) -> str:
    parsed = urlsplit(endpoint)
    if not parsed.scheme or not parsed.hostname:
        raise ValueError("invalid MCP HTTP endpoint")
    host = parsed.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    if parsed.port:
        host += f":{parsed.port}"
    fingerprint = hashlib.sha256(parsed.path.encode("utf-8")).hexdigest()
    query_fingerprint = hashlib.sha256(parsed.query.encode("utf-8")).hexdigest()
    scheme = "mcp+https" if parsed.scheme.lower() == "https" else "mcp+http"
    return f"{scheme}://{host}/{quote(server_name, safe='')}/sha256={fingerprint}?query_sha256={query_fingerprint}"


def _circuit_store_for_cli(audit_db: str) -> PersistentCircuitStore:
    return PersistentCircuitStore(Path(audit_db).expanduser().resolve())


def _circuit_identity_from_args(args: argparse.Namespace) -> CircuitIdentity:
    database_identity = "sqlite://" + Path(args.audit_db).expanduser().resolve().as_posix()
    if args.backend_sha256:
        database = CircuitIdentity.from_identities(database_identity, "mcp+backend://fingerprint-placeholder")
        return CircuitIdentity(database.database_fingerprint, args.backend_sha256)
    return CircuitIdentity.from_identities(database_identity, args.backend_id)


def _mcp_circuit_list(args: argparse.Namespace) -> None:
    database_identity = "sqlite://" + Path(args.audit_db).expanduser().resolve().as_posix()
    database_fingerprint = CircuitIdentity.from_identities(
        database_identity, "mcp+backend://fingerprint-placeholder",
    ).database_fingerprint
    markers = [item for item in _circuit_store_for_cli(args.audit_db).list_markers()
               if item["database_sha256"] == database_fingerprint]
    print(json.dumps({"markers": markers}, ensure_ascii=True, sort_keys=True))


def _mcp_circuit_inspect(args: argparse.Namespace) -> None:
    identity = _circuit_identity_from_args(args)
    metadata = _circuit_store_for_cli(args.audit_db).inspect(identity)
    print(json.dumps({"open": metadata is not None, "marker": metadata}, ensure_ascii=True, sort_keys=True))


def _mcp_circuit_clear(args: argparse.Namespace) -> None:
    identity = _circuit_identity_from_args(args)
    store = _circuit_store_for_cli(args.audit_db)
    metadata = store.inspect(identity)
    if metadata is None:
        raise SystemExit("persistent circuit marker is unavailable")
    token = "clear:" + metadata["marker_key"][:12] + ":" + metadata["generation_sha256"]
    print(json.dumps({"open": True, "marker": metadata, "required_confirmation": token}, ensure_ascii=True, sort_keys=True))
    if args.confirm != token:
        raise SystemExit("confirmation token did not match")
    store.clear(identity, expected_marker_key=metadata["marker_key"],
                expected_generation_sha256=metadata["generation_sha256"])


def _mcp_stdio(args: argparse.Namespace) -> None:
    backend_argv = shlex.split(args.backend_cmd) if args.backend_cmd else ["traceguard-echo-backend"]
    backend_identity = _stdio_backend_identity(args.mcp_server, args.mcp_server, backend_argv, None)
    circuit_store, _ = _persistent_circuit_settings(args.audit_db, backend_identity)
    bindings = _tool_bindings_for_cli(args)
    store, session_id = _audit_session(
        args.audit_db,
        kind="mcp_stdio",
        name=args.mcp_server,
        user_request=args.user_request,
        metadata={"policy": args.policy, "backend_cmd": args.backend_cmd},
    )
    recorder = TraceRecorder(audit_store=store, session_id=session_id)
    runtime = TraceGuardRuntime(
        recorder=recorder,
        policy_path=args.policy,
        tool_bindings=bindings,
        runtime_context={
            "entrypoint": "mcp_stdio",
            "mcp_server": args.mcp_server,
            "backend_cmd_sha256": sha256_text(args.backend_cmd) if args.backend_cmd else None,
        },
    )
    guard = MCPGuardProxy(runtime=runtime)
    backend = ProcessBackend(shlex.split(args.backend_cmd)) if args.backend_cmd else EchoBackend()
    proxy = MCPStdioProxy(
        guard=guard,
        backend=backend,
        user_request=args.user_request,
        mcp_server=args.mcp_server,
        audit_store=store,
        session_id=session_id,
        persistent_circuit_store=circuit_store,
        database_identity=("sqlite://" + Path(args.audit_db).expanduser().resolve().as_posix()) if circuit_store else None,
        backend_identity=backend_identity,
    )
    try:
        proxy.serve(sys.stdin, sys.stdout)
    finally:
        proxy.close()
        if store is not None:
            store.close()


def _mcp_http(args: argparse.Namespace) -> None:
    backend_identity = _http_backend_identity(args.endpoint, args.mcp_server)
    circuit_store, _ = _persistent_circuit_settings(args.audit_db, backend_identity)
    bindings = _tool_bindings_for_cli(args)
    store, session_id = _audit_session(
        args.audit_db,
        kind="mcp_http",
        name=args.mcp_server,
        user_request=args.user_request,
        metadata={"policy": args.policy, "endpoint_sha256": sha256_text(args.endpoint)},
    )
    recorder = TraceRecorder(audit_store=store, session_id=session_id)
    runtime = TraceGuardRuntime(
        recorder=recorder,
        policy_path=args.policy,
        tool_bindings=bindings,
        runtime_context={
            "entrypoint": "mcp_http",
            "mcp_server": args.mcp_server,
            "endpoint_origin": _endpoint_origin(args.endpoint),
            "endpoint_path_sha256": sha256_text(args.endpoint.split("?", 1)[0]),
        },
    )
    proxy = MCPStdioProxy(
        guard=MCPGuardProxy(runtime=runtime),
        backend=StreamableHTTPBackend(args.endpoint, timeout=args.timeout),
        user_request=args.user_request,
        mcp_server=args.mcp_server,
        audit_store=store,
        session_id=session_id,
        persistent_circuit_store=circuit_store,
        database_identity=("sqlite://" + Path(args.audit_db).expanduser().resolve().as_posix()) if circuit_store else None,
        backend_identity=backend_identity,
    )
    try:
        proxy.serve(sys.stdin, sys.stdout)
    finally:
        proxy.close()
        if store is not None:
            store.close()


def _mcp_http_resilience_eval(args: argparse.Namespace) -> None:
    report = build_streamable_http_resilience_evidence(
        out_path=args.out,
        html_out_path=args.html_out,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    print(f"streamable HTTP resilience evidence written: {args.out}", file=sys.stderr)
    print(f"streamable HTTP resilience evidence html written: {args.html_out}", file=sys.stderr)
    if not report.get("summary", {}).get("all_passed"):
        raise SystemExit(2)


def _mcp_ecosystem_evidence(args: argparse.Namespace) -> None:
    report = build_ecosystem_evidence(config_path=args.config, policy_path=args.policy, out_path=args.out)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    print(f"mcp ecosystem evidence written: {args.out}", file=sys.stderr)


def _real_mcp_eval(args: argparse.Namespace) -> None:
    report = build_real_mcp_eval(
        config_path=args.config,
        policy_path=args.policy,
        out_path=args.out,
        html_out_path=args.html_out,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    print(f"bundled mcp compatibility eval written: {args.out}", file=sys.stderr)
    print(f"bundled mcp compatibility eval html written: {args.html_out}", file=sys.stderr)


def _live_mcp_eval(args: argparse.Namespace) -> None:
    report = build_live_mcp_eval(
        config_path=args.config,
        policy_path=args.policy,
        out_path=args.out,
        html_out_path=args.html_out,
        env_file=getattr(args, "env_file", "") or None,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    print(f"live third-party mcp eval written: {args.out}", file=sys.stderr)
    print(f"live third-party mcp eval html written: {args.html_out}", file=sys.stderr)
    if not report.get("summary", {}).get("all_passed"):
        raise SystemExit(2)


def _hosted_mcp_eval(args: argparse.Namespace) -> None:
    report = build_hosted_mcp_eval(
        config_path=args.config,
        policy_path=args.policy,
        out_path=args.out,
        html_out_path=args.html_out,
    )
    print(json.dumps(report.get("summary", {}), ensure_ascii=False, separators=(",", ":")))
    if not report.get("summary", {}).get("all_passed"):
        raise SystemExit(2)


def _authenticated_hosted_mcp_eval(args: argparse.Namespace) -> None:
    targets = load_authenticated_manifest(args.config)
    token_values: dict[str, str] = {}
    if args.local_fixture:
        token_values = {"TRACEGUARD_TEST_BEARER": "local-test-bearer"}
    elif args.env_file:
        for target in targets:
            env_name = target["required_env"][0]
            credentials = load_authenticated_credentials(args.env_file, [env_name])
            token_values[env_name] = credentials.token_provider()
    probe_runner = None
    fixture_servers = None
    if args.local_fixture:
        from demo.mock_authenticated_http_mcp_server import AuthenticatedMockMCPServer
        from traceguard import mcp_ecosystem

        fixture_servers = (
            AuthenticatedMockMCPServer(token="local-test-bearer", stateful=True, recover_once=True),
            AuthenticatedMockMCPServer(token="local-test-bearer", stateful=False),
        )
        fixture_servers[0].__enter__()
        fixture_servers[1].__enter__()
        endpoints = {
            "authenticated-context": fixture_servers[0].endpoint,
            "authenticated-search": fixture_servers[1].endpoint,
        }

        def probe_runner(target: dict[str, object], _policy_path: str) -> dict[str, object]:
            backends: list[StreamableHTTPBackend] = []
            def factory(current: dict[str, object]) -> StreamableHTTPBackend:
                backend = StreamableHTTPBackend(
                    endpoints[str(current["name"])], timeout=2.0,
                    bearer_token_provider=lambda: "local-test-bearer",
                )
                backends.append(backend)
                return backend
            evidence = mcp_ecosystem._probe_target(
                target,
                policy_path=_policy_path,
                backend_factory=factory,
                include_transport_evidence=True,
            )
            evidence["auth_configured"] = bool(backends) and all(
                backend.transport_evidence_snapshot().get("auth_configured") is True
                for backend in backends
            )
            return evidence
    try:
        report = build_authenticated_hosted_mcp_eval(
            config_path=args.config,
            policy_path=args.policy,
            token_values=token_values,
            out_path=args.out,
            html_out_path=args.html_out,
            generated_at=args.generated_at or None,
            probe_runner=probe_runner,
        )
    finally:
        if fixture_servers is not None:
            fixture_servers[1].__exit__(None, None, None)
            fixture_servers[0].__exit__(None, None, None)
    print(json.dumps(report.get("summary", {}), ensure_ascii=True, separators=(",", ":")))
    print(f"authenticated JSON written: {Path(args.out).name}", file=sys.stderr)
    print(f"authenticated HTML written: {Path(args.html_out).name}", file=sys.stderr)
    if not report.get("summary", {}).get("all_passed"):
        raise SystemExit(2)


def _evaluation_summary(args: argparse.Namespace) -> None:
    report = build_evaluation_summary(
        scenarios_dir=args.scenarios_dir,
        policy_path=args.policy,
        metrics_path=args.metrics,
        coverage_path=args.coverage,
        alignment_batch_path=args.alignment_batch,
        mcp_ecosystem_path=args.mcp_ecosystem,
        memory_recovery_path=args.memory_recovery,
        out_path=args.out,
        html_out_path=args.html_out,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    print(f"evaluation summary written: {args.out}", file=sys.stderr)
    print(f"evaluation summary html written: {args.html_out}", file=sys.stderr)


def _memory_recovery_report(args: argparse.Namespace) -> None:
    trace = json.loads(Path(args.trace).read_text(encoding="utf-8"))
    report = build_memory_recovery_report(trace, out_path=args.out)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    print(f"memory recovery report written: {args.out}", file=sys.stderr)


def _qdrant_rag_recovery_failure(args: argparse.Namespace, code: str) -> None:
    from traceguard.rag_recovery_evidence import (
        build_failed_qdrant_rag_recovery_evidence,
        render_qdrant_rag_recovery_json,
        write_qdrant_rag_recovery_report,
    )

    report = build_failed_qdrant_rag_recovery_evidence(code)
    try:
        write_qdrant_rag_recovery_report(report, args.out, args.html_out)
    except Exception:
        raise SystemExit(2) from None
    print(render_qdrant_rag_recovery_json(report), end="")
    raise SystemExit(2)


def _qdrant_rag_recovery_eval(args: argparse.Namespace) -> None:
    try:
        from traceguard.qdrant_recovery import load_qdrant_recovery_config
        from traceguard.rag_recovery_evidence import (
            QdrantRagRecoveryEvidenceError,
            build_qdrant_rag_recovery_evidence,
            write_qdrant_rag_recovery_report,
        )
    except ModuleNotFoundError as error:
        if error.name != "qdrant_client":
            raise
        print("Qdrant evaluation requires qdrant-client. Install the project dependencies first.", file=sys.stderr)
        raise SystemExit(2) from None

    try:
        config = load_qdrant_recovery_config(args.config)
    except Exception:
        _qdrant_rag_recovery_failure(args, "config_invalid")
        return

    if args.storage_root:
        try:
            report = build_qdrant_rag_recovery_evidence(
                config,
                storage_root=args.storage_root,
                storage_provenance="explicit",
            )
        except QdrantRagRecoveryEvidenceError as error:
            _qdrant_rag_recovery_failure(args, error.code)
            return
        except Exception:
            _qdrant_rag_recovery_failure(args, "benchmark_failed")
            return
    else:
        try:
            with tempfile.TemporaryDirectory(prefix="traceguard-qdrant-eval-") as directory:
                os.chmod(directory, 0o700)
                report = build_qdrant_rag_recovery_evidence(
                    config,
                    storage_root=directory,
                    storage_provenance="ephemeral",
                )
        except QdrantRagRecoveryEvidenceError as error:
            _qdrant_rag_recovery_failure(args, error.code)
            return
        except Exception:
            _qdrant_rag_recovery_failure(args, "benchmark_failed")
            return

    try:
        write_qdrant_rag_recovery_report(report, args.out, args.html_out)
    except Exception:
        raise SystemExit(2) from None
    print(
        json.dumps(
            {
                "schema_version": report["schema_version"],
                "status": report["status"],
                "summary": report["summary"],
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    )
    if not report["summary"]["all_passed"]:
        raise SystemExit(1)


def _submission_archive_audit(args: argparse.Namespace) -> None:
    report = audit_submission_archive(args.archive, out_path=args.out or None)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if args.out:
        print(f"submission archive audit written: {args.out}", file=sys.stderr)
    if not report["ok"]:
        raise SystemExit(2)


def _mcp_stdio_config(args: argparse.Namespace) -> None:
    bindings = _tool_bindings_for_cli(args)
    store = create_store(_cli_store_config(args.audit_db))
    server = store.get_mcp_server(args.server_id)
    if server is None:
        store.close()
        raise SystemExit(f"MCP server config not found: {args.server_id}")
    if not server["enabled"]:
        store.close()
        raise SystemExit(f"MCP server config is disabled: {server['name']}")

    command = [server["command"], *list(server["args"])]
    backend_env = dict(server["env"])
    backend_identity = _stdio_backend_identity(server["id"], server["name"], command, backend_env)
    database_identity = "sqlite://" + Path(args.audit_db).expanduser().resolve().as_posix()
    circuit_store, _ = _persistent_circuit_settings(args.audit_db, backend_identity)
    session_id = store.create_session(
        kind="mcp_stdio",
        name=server["name"],
        user_request=args.user_request,
        metadata={
            "policy": args.policy,
            "mcp_server_id": server["id"],
            "backend_cmd": shlex.join(command),
            "config_source": "mcp_servers",
        },
    )
    recorder = TraceRecorder(audit_store=store, session_id=session_id)
    backend_cmd = shlex.join(command)
    runtime = TraceGuardRuntime(
        recorder=recorder,
        policy_path=args.policy,
        tool_bindings=bindings,
        runtime_context={
            "entrypoint": "mcp_stdio_config",
            "mcp_server_id": server["id"],
            "mcp_server_name": server["name"],
            "config_source": "mcp_servers",
            "backend_cmd_sha256": sha256_text(backend_cmd),
        },
    )
    guard = MCPGuardProxy(runtime=runtime)
    backend = ProcessBackend(command, env=backend_env)
    proxy = MCPStdioProxy(
        guard=guard,
        backend=backend,
        user_request=args.user_request,
        mcp_server=server["name"],
        audit_store=store,
        session_id=session_id,
        persistent_circuit_store=circuit_store,
        database_identity=database_identity if circuit_store else None,
        backend_identity=backend_identity,
    )
    try:
        proxy.serve(sys.stdin, sys.stdout)
    finally:
        proxy.close()
        store.close()


def _mcp_import_config(args: argparse.Namespace) -> None:
    document = load_mcp_config_file(args.path)
    parsed = parse_mcp_config_document(document, source=args.path)
    store = create_store(_cli_store_config(args.audit_db))
    try:
        result = import_mcp_server_configs(store, parsed["servers"])
    finally:
        store.close()
    print(
        json.dumps(
            {
                "source": parsed["source"],
                "total_entries": parsed["total_entries"],
                "imported_count": result["imported_count"],
                "skipped_count": result["skipped_count"],
                "warnings": parsed["warnings"],
                "imported": result["imported"],
                "skipped": result["skipped"],
            },
            ensure_ascii=False,
            indent=2,
        )
    )


def _mcp_protect_config(args: argparse.Namespace) -> None:
    document = load_mcp_config_file(args.path)
    store = create_store(_cli_store_config(args.audit_db))
    try:
        result = protect_mcp_config_document(
            store,
            document,
            source=args.path,
            audit_db=args.audit_db,
            policy=args.policy,
            user_request=args.user_request,
            python_command=args.python_command,
        )
    finally:
        store.close()
    output = json.dumps(result["protected_config"], ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(output + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "source": result["source"],
                "total_entries": result["total_entries"],
                "imported_count": result["imported_count"],
                "skipped_count": result["skipped_count"],
                "warnings": result["warnings"],
                "protected_config": result["protected_config"],
                "out": args.out,
            },
            ensure_ascii=False,
            indent=2,
        )
    )


def _mcp_discover_configs(args: argparse.Namespace) -> None:
    candidates = discover_mcp_client_configs(
        home=args.home or None,
        include_missing=args.include_missing,
    )
    print(json.dumps({"configs": candidates}, ensure_ascii=False, indent=2))


def _mcp_install_config(args: argparse.Namespace) -> None:
    source_path = args.path
    if not source_path:
        discovered = discover_mcp_client_configs(home=args.home or None, include_missing=False)
        if not discovered:
            raise SystemExit("No MCP client config found. Provide a path or use --home with a test directory.")
        source_path = discovered[0]["path"]

    store = create_store(_cli_store_config(args.audit_db))
    try:
        result = install_protected_mcp_config(
            store,
            source_path=source_path,
            target_path=args.target or None,
            audit_db=args.audit_db,
            policy=args.policy,
            user_request=args.user_request,
            python_command=args.python_command,
            backup=not args.no_backup,
            dry_run=args.dry_run,
        )
    finally:
        store.close()
    print(json.dumps(result, ensure_ascii=False, indent=2))


def _mcp_restore_config(args: argparse.Namespace) -> None:
    result = restore_mcp_config_backup(
        args.path,
        backup_path=args.backup or None,
        dry_run=args.dry_run,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))


def _setup_report_cli(args: argparse.Namespace) -> None:
    store = create_store(_cli_store_config(args.audit_db))
    try:
        report = _setup_report(
            store,
            Path(args.audit_db),
            home=args.home or None,
            include_missing=args.include_missing,
            limit=args.limit,
        )
    finally:
        store.close()
    output = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(output + "\n", encoding="utf-8")
    print(output)


def _policy_list(_args: argparse.Namespace) -> None:
    print(json.dumps({"profiles": list_policy_profiles()}, ensure_ascii=False, indent=2))


def _policy_export(args: argparse.Namespace) -> None:
    result = export_policy_profile(args.path, out=args.out)
    print(json.dumps(result, ensure_ascii=False, indent=2))


def _policy_save(args: argparse.Namespace) -> None:
    raw = Path(args.input).read_text(encoding="utf-8")
    data = json.loads(raw)
    result = save_policy_profile(args.path, data)
    print(json.dumps(result, ensure_ascii=False, indent=2))


def _console(args: argparse.Namespace) -> None:
    run_console(args.audit_db, args.host, args.port)


def _gateway(args: argparse.Namespace) -> None:
    if args.mode == "stdio":
        if args.endpoint:
            raise SystemExit("stdio gateway does not accept an endpoint")
        _mcp_stdio(args)
        return
    if not args.endpoint:
        raise SystemExit("http gateway requires an endpoint")
    _mcp_http(args)


def _gateway_http_listener(args: argparse.Namespace) -> None:
    bindings = _tool_bindings_for_cli(args)
    allowlist = _tool_allowlist_for_cli(args)
    from traceguard.audit_pool import AuditStorePool
    config = _cli_store_config(args.audit_db)
    pool_size = int(os.environ.get("TRACEGUARD_AUDIT_POOL_SIZE", "0"))
    if pool_size < 0 or pool_size > 32:
        raise ValueError("audit pool size must be between 0 and 32")
    if pool_size and config.backend != "postgres":
        raise ValueError("audit connection pooling requires PostgreSQL")
    pool = AuditStorePool(lambda: create_store(config), size=pool_size) if pool_size else None

    def audit_session():
        if pool is not None:
            return pool.acquire(), None, False, None, pool.release
        return create_store(config), None, True

    try:
        run_gateway_http(
            host=args.host, port=args.port, endpoint=args.endpoint,
            policy_path=args.policy, timeout=args.timeout, audit_session=audit_session,
            max_sessions_per_principal=args.max_sessions_per_principal,
            tool_bindings=bindings, tool_allowlist=allowlist,
        )
    finally:
        if pool is not None:
            pool.close()


def _gateway_http_supervisor(args: argparse.Namespace) -> None:
    _tool_bindings_for_cli(args)
    _tool_allowlist_for_cli(args)  # Fail startup before workers spawn on a bad allowlist.
    if args.workers != 1:
        raise SystemExit("HTTP sessions require exactly one worker per listener; use sticky routing across listeners")
    from traceguard.gateway_auth import GatewayCredentials
    GatewayCredentials(os.environ.get("TRACEGUARD_GATEWAY_CREDENTIALS_FILE", ""))
    children = [multiprocessing.Process(target=_gateway_http_listener, args=(args,)) for _ in range(args.workers)]
    for child in children:
        child.start()
    def stop(_signum, _frame):
        for child in children:
            if child.is_alive(): child.terminate()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    for child in children:
        child.join()
    if any(child.exitcode for child in children):
        raise SystemExit("HTTP gateway worker exited unsuccessfully")


def _tool_bindings_for_cli(args: argparse.Namespace) -> ToolBindingRegistry | None:
    path = getattr(args, "tool_bindings", None)
    if path is None:
        return None
    try:
        return load_tool_bindings(path)
    except ValueError as error:
        raise SystemExit(f"Invalid trusted tool bindings: {error}") from None


def _tool_allowlist_for_cli(args: argparse.Namespace):
    from traceguard.tool_allowlist import load_tool_allowlist
    path = getattr(args, "tool_allowlist", None)
    if path is None:
        return None
    try:
        return load_tool_allowlist(path)
    except ValueError as error:
        raise SystemExit(f"Invalid MCP tool allowlist: {error}") from None


def _validate_tool_bindings(args: argparse.Namespace) -> None:
    bindings = _tool_bindings_for_cli(argparse.Namespace(tool_bindings=args.path))
    print(json.dumps({"status": "valid", **bindings.provenance}, sort_keys=True))


def _verify_tool_bindings(args: argparse.Namespace) -> None:
    bindings = _tool_bindings_for_cli(argparse.Namespace(tool_bindings=args.path))
    if any(binding.mcp_server != args.mcp_server for binding in bindings.bindings):
        raise SystemExit("Trusted bindings contain a different mcp_server than --mcp-server")
    if isinstance(args.timeout, bool) or not isinstance(args.timeout, (int, float)) or args.timeout <= 0:
        raise SystemExit("--timeout must be a positive number")
    try:
        command = shlex.split(args.backend_cmd)
    except ValueError:
        raise SystemExit("--backend-cmd is not valid shell syntax") from None
    if not command:
        raise SystemExit("--backend-cmd must not be empty")
    try:
        backend = ProcessBackend(command, response_timeout_seconds=args.timeout, suppress_stderr=True)
    except (OSError, ValueError) as error:
        raise SystemExit(f"Cannot start MCP backend: {error}") from None
    try:
        initialize = backend.request({
            "jsonrpc": "2.0", "id": "traceguard-verify-init", "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "traceguard-binding-verifier", "version": "1"},
            },
        })
        if not isinstance(initialize, dict) or "error" in initialize or "result" not in initialize:
            raise ValueError("Backend initialize failed")
        backend.request({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools_response = backend.request({"jsonrpc": "2.0", "id": "traceguard-verify-tools", "method": "tools/list"})
        report = verify_tool_bindings(bindings, tools_response)
    except (OSError, ValueError, RuntimeError, TimeoutError) as error:
        raise SystemExit(str(error)) from None
    finally:
        backend.close()
    print(json.dumps(report, sort_keys=True))


def _worker(args: argparse.Namespace) -> None:
    config = parse_store_config()
    store = create_store(config)
    audit_dsn = os.environ.get("TRACEGUARD_AUDIT_POSTGRES_DSN", "")
    audit_password_file = os.environ.get("TRACEGUARD_AUDIT_POSTGRES_PASSWORD_FILE", "")
    audit_store = create_store(StoreConfig(backend="postgres", postgres_dsn=audit_dsn, postgres_password_file=audit_password_file)) if audit_dsn else store
    if audit_store is not store:
        audit_store.apply_migrations()
    def expand_gateway_trace(job):
        payload = job["payload"]
        if isinstance(payload, str):
            payload = json.loads(payload)
        audit_store.write_outbox_trace(
            payload["session_id"], kind="gateway_http", name="gateway-backend", events=payload["events"],
        )
    def expand_gateway_traces(jobs):
        rows = []
        for job in jobs:
            payload = job["payload"]
            if isinstance(payload, str):
                payload = json.loads(payload)
            rows.append({
                "session_id": payload["session_id"],
                "kind": "gateway_http",
                "name": "gateway-backend",
                "events": payload["events"],
            })
        audit_store.write_outbox_traces_batch(rows)
    metrics = MetricRegistry()
    worker_id = getattr(args, "worker_id", "") or os.environ.get("TRACEGUARD_WORKER_ID", "") or socket.gethostname()
    metrics_host = getattr(args, "metrics_host", "127.0.0.1")
    metrics_port = getattr(args, "metrics_port", 9100)
    metrics_enabled = bool(metrics_host) and metrics_port > 0
    backlog_refresh_seconds = float(os.environ.get("TRACEGUARD_WORKER_BACKLOG_REFRESH_SECONDS", "5"))
    if backlog_refresh_seconds <= 0:
        raise SystemExit("TRACEGUARD_WORKER_BACKLOG_REFRESH_SECONDS must be positive")
    batch_handlers = {}
    if callable(getattr(audit_store, "write_outbox_traces_batch", None)):
        batch_handlers["gateway_trace_expand"] = expand_gateway_traces
    scheduler = DurableWorkerScheduler(
        store,
        worker_id,
        {"gateway_trace_expand": expand_gateway_trace},
        metrics=metrics,
        batch_handlers=batch_handlers,
        backlog_refresh_seconds=backlog_refresh_seconds,
    )
    run_worker(
        interval=args.interval,
        scheduler=scheduler,
        metrics=metrics if metrics_enabled else None,
        metrics_host=metrics_host,
        metrics_port=metrics_port,
    )


def _worker_backlog_snapshot(_args: argparse.Namespace) -> None:
    store = create_store(parse_store_config())
    try:
        snapshot = store.worker_backlog_snapshot()
        required = {"pending", "running", "completed", "dead_letter", "queue_depth", "retrying_count", "oldest_pending_age_seconds"}
        if set(snapshot) != required:
            raise SystemExit("worker backlog snapshot is incomplete")
        print(json.dumps(snapshot, sort_keys=True, separators=(",", ":")))
    finally:
        store.close()


def _postgres_migrate(_args: argparse.Namespace) -> None:
    config = parse_store_config()
    if config.backend != "postgres":
        raise SystemExit("postgres store backend is required")
    store = create_store(config)
    try:
        store.apply_migrations()
    finally:
        store.close()


def _audit_session(
    audit_db: str,
    *,
    kind: str,
    name: str,
    user_request: str = "",
    metadata: dict | None = None,
) -> tuple[AuditStore | None, str | None]:
    if not audit_db and not (
        "TRACEGUARD_STORE_BACKEND" in os.environ or "TRACEGUARD_SQLITE_PATH" in os.environ
    ):
        return None, None
    store = create_store(_cli_store_config(audit_db))
    session_id = store.create_session(kind=kind, name=name, user_request=user_request, metadata=metadata)
    return store, session_id


def _cli_store_config(audit_db: str = "") -> StoreConfig:
    config = parse_store_config()
    if config.backend == "sqlite" and audit_db:
        return StoreConfig(backend="sqlite", sqlite_path=audit_db)
    return config


if __name__ == "__main__":
    main()
