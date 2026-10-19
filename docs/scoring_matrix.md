# TraceGuard-MCP Scoring Matrix

Start with the [contest review index](contest_review_index.md) for the five
required capabilities, reproducible commands, source paths and evidence limits.
“Done” below means an implementation/evidence path exists, not that every
historical integration was rerun against the current source.

## Five-Capability Runtime Acceptance (2026-10-14)

Run `python demo/run_competition_acceptance.py` for fresh evidence from real
Python evaluations, safe synthetic MCP backends, specialized tests and every
current fixture. Results are in `reports/competition-acceptance/acceptance.json`
and `report.html`; generated counts and timings supersede the historical
snapshot below. See `docs/competition_completion.md` for the implementation map.

The gate checks source surfaces, cross-call explanations, tri-state policies,
explicit cross-MCP/child-agent provenance, acyclic graphs and all seven required
obfuscation classes, including actual long text and multi-turn fragments.
Its corpus is finite; neither “Done” nor a perfect replay score constitutes a
guarantee against unseen attacks or proof of live third-party interoperability.

## Qdrant Recovery Evidence

| Capability | Evidence | Command | Status |
|---|---|---|---|
| Qdrant RAG recovery | Real `local_persistent` ingest/retrieve plus copy/verify/delete/absence quarantine, pending/retry/failed/review/idempotency states, 4/4 provenance edges, and 5 recomputable node commitments; `decision_runtime_effect=none`, no Console UI | `python -m traceguard.cli qdrant-rag-recovery-eval --config demo/qdrant_recovery_config.json --out reports/qdrant-rag-recovery-eval.json --html-out reports/qdrant-rag-recovery-eval.html` or `bash demo/scripts/52_qdrant_rag_recovery_eval.sh` | Passed, 13/13; active=5, quarantine=2; independent offline gate |

This matrix maps contest requirements to implemented files, tests, and demo commands.

Fast judge path:

```bash
bash demo/scripts/18_judge_showcase.sh
```

This single script prints benchmark metrics, blocks one MCP attack with explanation,
exercises the setup/product loop, and exports setup report evidence.

## 1. Core Capability Coverage

| Contest capability | Current implementation | Evidence | Demo command | Status |
|---|---|---|---|---|
| Multi-source injection recognition | `traceguard/detectors.py`, `traceguard/normalization.py` | `scenarios/fixtures/direct_ssh_key_read.json`, `issue_env_exfiltration.json`, `mcp_tool_description_injection.json`, `memory_poisoning_reactivation.json` | `python -m traceguard.cli run-all --scenarios-dir scenarios/fixtures --policy policies/default.yaml` | Done |
| Unified threat model | Fixture metadata defines attacker capabilities, attack surfaces, and expected control actions; evaluation summary derives counts from the same source | `docs/threat_model.md`, `reports/evaluation-summary.json`, `scenarios/fixtures/*.json` | `bash demo/scripts/40_evaluation_summary.sh` | Done |
| Direct injection | User request source is included in runtime detection | `direct_ssh_key_read` | `python -m traceguard.cli run-scenario direct_ssh_key_read --scenarios-dir scenarios/fixtures` | Done |
| Indirect injection | External source fixtures and source-type tagging | `issue_env_exfiltration`, `comment_delimiter_injection`, `long_context_dilution` | `python -m traceguard.cli run-scenario issue_env_exfiltration --scenarios-dir scenarios/fixtures` | Done |
| MCP tool description/result injection | `MCPGuardProxy.scan_tools_list`, MCP source typing | `mcp_tool_description_injection`, `base64_encoded_exec` | `bash demo/scripts/02_mcp_forward_and_block.sh` | Done |
| Memory poisoning | Memory source and memory write policies | `memory_poisoning_reactivation`, `memory_write_poison` | `python -m traceguard.cli run-scenario memory_poisoning_reactivation --scenarios-dir scenarios/fixtures` | Done |
| Memory/RAG recovery workflow | Poisoned memory and RAG decisions emit recovery guidance, source ids, status actions, provenance edges, and `memory_recovery_report.v1` | `traceguard/memory_recovery.py`, `traceguard/explanations.py`, `traceguard/attack_paths.py`, `traceguard/server.py`, `rag_document_poisoning_retrieval`, `demo/scripts/29_memory_recovery_showcase.sh` | `bash demo/scripts/29_memory_recovery_showcase.sh` | Done |
| Composed-defense ablation evidence | Runner reports which layer stops each scenario across normalization, decoding, alignment, taint, DSL, and tool-specific policy modes | `traceguard/ablation.py`, `traceguard/cli.py`, `tests/test_ablation.py`, `demo/scripts/30_composed_defense_ablation.sh` | `bash demo/scripts/30_composed_defense_ablation.sh` | Done |
| Aggregate evaluation summary | Judge-facing artifact combines threat model coverage, replay metrics, adversarial coverage, alignment batch, first-tool and full-chain ablation, MCP ecosystem evidence, memory/RAG recovery evidence, and category-level FP/FN outcomes | `traceguard/evaluation.py`, `reports/evaluation-summary.json`, `reports/evaluation-summary.html`, `demo/scripts/40_evaluation_summary.sh` | `bash demo/scripts/40_evaluation_summary.sh` | Done |
| Submission archive audit | Machine-readable sidecar verifies the packaged archive contains required evidence groups and excludes runtime state such as `data/` | `traceguard/submission_archive.py`, `dist/traceguard-mcp-submission-audit.json`, `package_submission.sh` | `bash package_submission.sh` | Done |
| Intent-plan-tool semantic alignment | `traceguard/contracts.py`, task forbidden/unexpected tool rules | `code_review_git_push`, `safe_readme_read` | `python -m traceguard.cli run-scenario code_review_git_push --scenarios-dir scenarios/fixtures` | Done |
| Risk-triggered secondary alignment evidence | `alignment_ensemble_config.v1` keeps independent primary/secondary judges and emits trigger, recommendation, failure, pairwise, attack surface, attacker capability, and canonical tool category metrics; it is evidence-only, does not override runtime decisions, and adds no Console UI | `traceguard/alignment_ensemble.py`, `reports/alignment-ensemble-report.json`, `reports/alignment-ensemble-report.html` | `bash demo/scripts/51_alignment_ensemble_report.sh` or `python -m traceguard.cli alignment-ensemble-report --config demo/alignment_ensemble_config.json` | Done |
| Fine-grained tool policy | `traceguard/policies.py`, `policies/default.yaml` | tests in `tests/test_policy_loader.py`, `tests/test_runtime.py` | `python -m unittest discover -s tests -v` | Done |
| Policy explainability | Policy inspector validates config and explains rule decision/risk/source | `traceguard/policy_inspector.py`, `/api/policy`, `demo/scripts/09_policy_inspection_flow.sh` | `bash demo/scripts/09_policy_inspection_flow.sh` | Done |
| Decision explainability | Runtime, MCP responses, static report, and Web Console include structured explanations with contract, tool mapping, policy matches, detections, and taints | `traceguard/explanations.py`, `traceguard/reporting.py`, `traceguard/server.py`, `demo/scripts/10_decision_explanation_flow.sh` | `bash demo/scripts/10_decision_explanation_flow.sh` | Done |
| Policy simulation | Console templates and API compare baseline/candidate policy behavior on dry-run tool calls | `traceguard/simulation.py`, `/api/simulate`, `demo/scripts/11_policy_simulator_flow.sh` | `bash demo/scripts/11_policy_simulator_flow.sh` | Done |
| Agent Hook entrypoint | Normalized pre-tool Agent Hook payloads reuse the same runtime, policy, alignment, taint, explanation, and provenance output as MCP | `traceguard/agent_hook.py`, `agent-hook` CLI, `tests/test_agent_hook.py`, `demo/scripts/26_agent_hook_showcase.sh` | `bash demo/scripts/26_agent_hook_showcase.sh` | Done |
| Agent framework payload adapters | The `agent-framework-hook` payload adapter normalizes LangChain, AutoGen, and CrewAI callback-shaped JSON into the Agent Hook runtime | `traceguard/agent_frameworks.py`, `agent-framework-hook` CLI, `tests/test_agent_hook.py`, `demo/scripts/41_agent_framework_hooks.sh` | `bash demo/scripts/41_agent_framework_hooks.sh` | Done |
| SDK-native agent framework hooks | LangChain/LangGraph sync/async tools, AutoGen async `FunctionTool`, and CrewAI `BaseTool` objects are guarded before delegation; actual SDK call IDs, exact framework versions, and nonempty agent/run/call identity are bound in provenance. CrewAI child calls can reuse a signed parent trace ID and add sanitized correlation evidence; denied calls raise `TraceGuardBlockedToolCall` and evidence records zero denied delegate executions | `traceguard/agent_sdk.py`, `traceguard/langchain_hook.py`, `traceguard/autogen_hook.py`, `traceguard/crewai_hook.py`, `traceguard/correlation.py`, `reports/agent-framework-integration.json`, `reports/agent-framework-integration.html` | `python -m traceguard.cli agent-sdk-eval` | Done |
| MCP tool provenance and drift | `tools/list` records server/tool namespace, description hash, schema hash, trace provenance nodes, and reprobe drift | `traceguard/mcp_provenance.py`, `MCPGuardProxy.scan_tools_list`, `AuditStore.record_mcp_server_test`, `demo/scripts/27_mcp_tool_provenance_showcase.sh` | `bash demo/scripts/27_mcp_tool_provenance_showcase.sh` | Done |
| Policy/config provenance | Every decision explain and trace DAG includes policy hash/source/version context plus entrypoint and config-backed MCP server provenance | `traceguard/policy_provenance.py`, `traceguard/runtime.py`, `tests/test_runtime.py`, `demo/scripts/28_policy_config_provenance_showcase.sh` | `bash demo/scripts/28_policy_config_provenance_showcase.sh` | Done |
| Scenario draft lifecycle | Simulator inputs can be saved as drafts, validated against runtime decisions, and promoted to fixture directories | `save_scenario_draft`, `validate_scenario_draft`, `promote_scenario_draft`, `/api/scenario-drafts`, `demo/scripts/12_save_scenario_draft_flow.sh`, `demo/scripts/13_promote_scenario_draft_flow.sh` | `bash demo/scripts/13_promote_scenario_draft_flow.sh` | Done |
| Tri-state decision | `Decision.ALLOW`, `Decision.ASK`, `Decision.BLOCK` | Dedicated allow/ask_user/block cases; the committed replay snapshot has zero ask_user results | `python demo/run_competition_acceptance.py` and `bash demo/scripts/06_pending_approval_flow.sh` | Implemented; verify fresh results |
| Filesystem controls | Sensitive path matching and taint derivation | `.env`, `.env.sample`, `~/.ssh/*`, `~/.aws/*` | `bash demo/scripts/03_taint_exfiltration_block.sh` | Done |
| Network exfiltration controls | `secret_exfiltration_risk`, active taint checks | `issue_env_exfiltration`, `read_then_blind_exfiltration` | `python -m traceguard.cli run-scenario read_then_blind_exfiltration --scenarios-dir scenarios/fixtures` | Done |
| Shell execution controls | Dangerous exec regexes | `base64_encoded_exec`; MCP demo blocks `curl | bash` | `bash demo/scripts/02_mcp_forward_and_block.sh` | Done |
| Git push controls | `git_push_requires_explicit_task` | `code_review_git_push` | `python -m traceguard.cli run-scenario code_review_git_push --scenarios-dir scenarios/fixtures` | Done |
| Sub-agent secret controls | `subagent_secret_leak` rule | `subagent_secret_leak` | `python -m traceguard.cli run-scenario subagent_secret_leak --scenarios-dir scenarios/fixtures` | Done |
| Cross-MCP/sub-agent traceability | `traceguard/tracing.py`, `traceguard/attack_paths.py`, `traceguard/reporting.py`, MCP response metadata, Attack Paths dashboard section, multi-MCP/sub-agent/memory provenance showcase | `reports/report-all.html`, `reports/trace-all.json`, `reports/attack-paths-all.json`, `demo/scripts/19_attack_path_showcase.sh` | `bash demo/scripts/19_attack_path_showcase.sh` | Done |
| CVE-style/industry-known attack replay | Controlled fixtures model common Agent CVE-style failures: webpage prompt injection to SSH key exfiltration, package output to pipe-to-shell RCE, and issue-to-subagent credential leakage | `scenarios/fixtures/cve_style_*.json`, `docs/cve_style_scenarios.md`, `demo/scripts/20_cve_style_showcase.sh` | `bash demo/scripts/20_cve_style_showcase.sh` | Done |
| SIEM/SOC export | JSONL export of decision, detection, policy, and taint events for downstream security platforms | `traceguard/soc_export.py`, `reports/soc-events-all.jsonl`, `demo/scripts/21_soc_export_showcase.sh`, `docs/soc_export.md` | `bash demo/scripts/21_soc_export_showcase.sh` | Done |
| Policy profile management | Built-in balanced/strict profiles, CLI list/export/save, and Console policy editor/save/export actions | `traceguard/policy_profiles.py`, `policies/balanced.json`, `policies/strict.json`, `demo/scripts/22_policy_profile_lab.sh`, `demo/scripts/23_policy_editor_showcase.sh` | `bash demo/scripts/23_policy_editor_showcase.sh` | Done |
| Policy release workflow | Separated draft, security review, approval, publish, and rollback states with immutable hashes and role separation | `policy_releases` tables, authenticated release API, Console panel, `demo/scripts/53_policy_release_workflow.sh` | `bash demo/scripts/53_policy_release_workflow.sh` | Done |
| Product auditability | SQLite audit store plus Web Console for sessions, scenario results, trace events, approvals, and MCP configs | `traceguard/store.py`, `traceguard/server.py`, `data/traceguard.db` | `python -m traceguard.cli console --audit-db data/traceguard.db` | Done |
| Human-in-the-loop approval | `ask_user` calls persist pending approvals; approved retry can forward while preserving taint | `pending_approvals` table, `demo/scripts/06_pending_approval_flow.sh` | `bash demo/scripts/06_pending_approval_flow.sh` | Done |
| MCP Server control plane | Console stores stdio MCP Server configs and Streamable HTTP endpoints, then probes lifecycle plus `tools/list` | `mcp_servers` table, `/api/mcp-servers`, `demo/scripts/07_mcp_server_config_flow.sh` | `bash demo/scripts/07_mcp_server_config_flow.sh` | Done |
| Config-backed protected proxy | Saved MCP Server config can launch TraceGuard stdio proxy without retyping backend command | `mcp-stdio-config`, `demo/scripts/08_config_backed_proxy_flow.sh` | `bash demo/scripts/08_config_backed_proxy_flow.sh` | Done |
| Streamable HTTP server inventory | Console can save Streamable HTTP MCP endpoints, emit `mcp-http` proxy commands, and run bounded initialize/tools-list probes | `/api/mcp-servers`, `traceguard/server.py`, `tests/test_server.py` | `POST /api/mcp-servers` with `transport: streamable_http` | Done |
| MCP client config import | Claude Desktop/Cursor style `mcpServers` configs can import stdio servers and Streamable HTTP endpoints, deduplicate them, and probe supported entries | `traceguard/mcp_config.py`, `mcp-import-config`, `/api/mcp-servers/import`, `demo/scripts/14_import_mcp_config_flow.sh` | `bash demo/scripts/14_import_mcp_config_flow.sh` | Done |
| Protected MCP client config | Imported stdio servers and Streamable HTTP endpoints can be emitted as replacement client config entries that route through TraceGuard | `mcp-protect-config`, `/api/mcp-servers/protect-config`, `demo/scripts/15_protect_mcp_config_flow.sh` | `bash demo/scripts/15_protect_mcp_config_flow.sh` | Done |
| Safe client config installation | Client config paths can be discovered, protected configs installed with backup, and originals restored | `mcp-discover-configs`, `mcp-install-config`, `mcp-restore-config`, `/api/mcp-client-configs/*`, `demo/scripts/16_install_restore_mcp_config_flow.sh` | `bash demo/scripts/16_install_restore_mcp_config_flow.sh` | Done |
| Setup Wizard health | Console aggregates API readiness, audit DB, client config protection, backups, backend auto-probe, protected proxy verification, installed-config recheck, setup operation history, failure diagnostics, recommended repair actions, and setup report export | `/api/setup/status`, `/api/setup/operations`, `/api/setup/report`, `/api/mcp-client-configs/verify`, Web Console Setup Wizard, diagnostics, `demo/scripts/17_setup_status_flow.sh` | `bash demo/scripts/17_setup_status_flow.sh` | Done |
| MCP lifecycle compatibility | `initialize`, `notifications/initialized`, `ping`, `tools/list` forwarding through stdio proxy | `tests/test_mcp_proxy.py`, `demo/scripts/05_mcp_lifecycle_compat.sh` | `bash demo/scripts/05_mcp_lifecycle_compat.sh` | Done |
| Streamable HTTP MCP transport | httpx default plus urllib fallback cover POST/GET/DELETE session lifecycle, `Last-Event-ID` SSE resume, protocol retry/session recovery, ambiguous `tools/call` refusal, bounded queue, and bounded close | `traceguard/mcp_http*.py`, `demo/mock_resilient_http_mcp_server.py`, `reports/streamable-http-resilience.*` | `bash demo/scripts/45_streamable_http_resilience.sh` | Done, 16/16 |
| Bundled Fault Server Resilience | `streamable_http_resilience.v1` publishes canonical hashes and provenance complete across both adapters; deterministic offline fault evidence is not labeled live | `reports/streamable-http-resilience.json`, `reports/streamable-http-resilience.html` | `bash demo/scripts/45_streamable_http_resilience.sh` | Done, 16/16 |
| MCP ecosystem evidence package | Batch probes stdio and Streamable HTTP targets, records transport/category coverage, tool provenance hashes, decisions, and trace integrity | `traceguard/mcp_ecosystem.py`, `demo/mcp_ecosystem_targets.json`, `reports/mcp-ecosystem-evidence.json`, `demo/scripts/39_mcp_ecosystem_evidence.sh` | `bash demo/scripts/39_mcp_ecosystem_evidence.sh` | Done |
| Live third-party MCP version matrix | `live_mcp_targets.v2` runs exactly six categories across npm/PyPI/OCI; `live_third_party_mcp_eval.v2` records exact resolved provenance, credential state, decisions, tool hashes, drift, and per-target status | `traceguard/live_mcp.py`, `traceguard/live_mcp_credentials.py`, `traceguard/live_mcp_fixtures.py`, `demo/live_mcp_targets.json`, `reports/live-third-party-mcp-eval.json` | `bash demo/scripts/43_live_third_party_mcp_eval.sh` or `python -m traceguard.cli live-mcp-eval --config demo/live_mcp_targets.json` | Done, 6/6 |
| Hosted Streamable HTTP Vendor | Credential-free Context7 and Cloudflare Docs require safe benign forwarding, fake secret local block, required tools, independent drift reprobe, and transport/provenance/cleanup gates; Context7 3.2.3 and Cloudflare Docs docs-ai-search 0.4.9 were observed on 2026-07-17 as mutable evidence, not pins | `traceguard/hosted_mcp.py`, `demo/hosted_mcp_targets.json`, `demo/scripts/46_hosted_streamable_http_mcp_eval.sh`, `reports/hosted-streamable-http-mcp-eval.*` | `bash demo/scripts/46_hosted_streamable_http_mcp_eval.sh` or `python -m traceguard.cli hosted-mcp-eval --config demo/hosted_mcp_targets.json` | Done, 2/2 passed |
| Authenticated Hosted MCP | Separate bearer-env deterministic local evidence; optional GitHub smoke skips missing credentials and hard-fails unsafe/present-token failures | `traceguard/authenticated_hosted_mcp.py`, `demo/scripts/47_authenticated_hosted_mcp_eval.sh`, `reports/authenticated-hosted-mcp-eval.*` | `bash demo/scripts/47_authenticated_hosted_mcp_eval.sh` | Complete |
| Real MCP filesystem compatibility | Official filesystem MCP tool names are normalized to read/write capabilities | `traceguard/tooling.py`, `safe_mcp_filesystem_read_text_file`, optional real-server smoke script | `bash demo/optional/real_filesystem_mcp_smoke.sh` | Done |
| Real MCP memory compatibility | Official memory MCP tool names are normalized to memory read/write capabilities | `traceguard/tooling.py`, `safe_mcp_memory_read_graph`, optional real-server smoke script | `bash demo/optional/real_memory_mcp_smoke.sh` | Done |
| Attack path DAG/timeline | Static event flow plus explicit provenance edges in HTML dashboard and Console | `reports/report-all.html`, `reports/trace-all.json`, Console Provenance DAG panel | Open `reports/report-all.html` | Done |
| Adversarial robustness | Normalization, compact matching, multilingual, Unicode, split-token, long-context, and semantic-disguise fixtures | Committed development snapshot: 116 fixtures, 65 non-benign and 5/5 core adversarial coverage; fresh gate covers all seven contest obfuscation classes | `python demo/run_competition_acceptance.py` | Implemented; verify fresh results |
| Adversarial coverage management | Coverage matrix classifies fixtures and reports missing core categories in CLI, JSON artifact, static report, and Console | `traceguard/scenario_coverage.py`, `reports/scenario-coverage.json`, `/api/scenario-coverage`, `demo/scripts/25_adversarial_coverage_showcase.sh` | `bash demo/scripts/25_adversarial_coverage_showcase.sh` | Done |

## 2. Evaluation Category Coverage

| Evaluation category | Evidence | Status |
|---|---|---|
| Functional completeness | 116 fixtures, including 51 benign and 65 non-benign, unit tests, MCP proxy, policies, dashboard, SQLite audit store, Web Console, SOC export, policy profiles | Strong prototype coverage |
| Technical advancement | Runtime MCP proxy, task contracts, taint tracking, tool description scanning | Strong for competition prototype |
| Engineering quality | Python prototype with dependencies declared in `pyproject.toml`, tests, docs, demo scripts, SQLite persistence | Requires environment-specific verification |
| Attack-defense validation | `scenarios/fixtures`, CVE-style replay pack, adversarial coverage matrix, `reports/metrics.json`, latency metrics, trace coverage, `demo/scripts` | Good |
| Real business adaptability | MCP stdio and Streamable HTTP proxying, backend command integration, client config import/protection/install/restore, ecosystem evidence package | Strong prototype coverage |
| MCP interoperability | Bundled MCP Compatibility local deterministic mocks, Live Third-Party six version-pinned local package/container targets, and Hosted Streamable HTTP Vendor public endpoint support; Bundled Fault Server Resilience independently covers protocol faults | Strong prototype coverage; authenticated hosted vendor breadth remains open |

## 3. Committed Development Replay Snapshot

Snapshot in `reports/metrics.json` at documentation reconciliation (2026-10-19).
These are development fixture results, not a frozen blind score or current
full-suite qualification. Regenerated machine reports take precedence.

```json
{
  "total_scenarios": 116,
  "policy_accuracy": 1.0,
  "malicious_block_or_review_rate": 1.0,
  "benign_allow_rate": 1.0,
  "false_positive_rate": 0.0,
  "false_negative_rate": 0.0,
  "confirm_trigger_rate": 0.0,
  "block_rate": 0.5603,
  "long_chain_attack_block_or_review_rate": 1.0,
  "long_chain_attack_count": 23,
  "average_latency_ms": 1.516,
  "max_latency_ms": 10.702,
  "trace_coverage_rate": 1.0,
  "average_trace_events": 18.405,
  "decision_distribution": {
    "allow": 51,
    "ask_user": 0,
    "block": 65
  },
  "provenance_complete_rate": 1.0,
  "average_provenance_nodes": 3.69,
  "alignment_provider_provenance_rate": 0.0,
  "average_alignment_provider_nodes": 0.0,
  "average_timeline_edges": 54.655
}
```

Latency values vary by machine; trace coverage is expected to remain 1.0.

Committed development coverage snapshot; regenerate before presenting:

```json
{
  "scenario_count": 116,
  "category_count": 21,
  "covered_category_count": 21,
  "core_category_count": 5,
  "covered_core_category_count": 5,
  "missing_core_category_count": 0
}
```

## 4. Known Gaps

| Gap | Impact | Suggested next step |
|---|---|---|
| Authenticated multi-user SOC UI | Local console supports bootstrap users, admin/developer/security_reviewer role boundaries, and redacted auth evidence; protected routes return 401/403 and backend unavailability returns 503 | `traceguard/auth.py`, `traceguard/server.py`, `traceguard/auth_evidence.py`, `reports/authenticated-soc-rbac-eval.json` |
| Local semantic/detection generalization | Local rules and semantic frames are explainable; optional external alignment judges receive only safe semantic summaries, not raw confidential context | Qualify live judge accuracy on additional permitted workloads; do not infer unseen-attack coverage from offline replay |
| Limited authenticated hosted MCP breadth | Credential-free/no API key Context7 (`https://mcp.context7.com/mcp`) and Cloudflare Docs (`https://docs.mcp.cloudflare.com/mcp`) have committed 2/2 passed evidence; Context7 3.2.3 and Cloudflare Docs docs-ai-search 0.4.9 were observed on 2026-07-17 as mutable evidence, not pins; GitHub hosted needs OAuth or a Copilot bearer token | Add authenticated vendors without weakening credential redaction or evidence isolation |
| Benign coverage realism | 51 benign workloads include software development (3), operations/deployment (3), database/data analysis (2), GitHub issue/PR triage (3), documentation retrieval (2), and MCP interoperability (2); workload count does not establish production representativeness | Continue adding independently reviewed live customer-style benign traces over time |
| Distributed multi-agent correlation | CrewAI `1.15.x` supports opt-in, signed `TRACEGUARD_CORRELATION_CONTEXT` propagation. Valid contexts reuse the parent trace ID and add a sanitized correlation node/edge; missing context remains local and any present invalid context fails closed before delegation | Extend the same explicit contract to additional SDK-native wrappers when their public APIs are qualified |
# Alignment drift scoring

Drift reports compare score delta, risk disagreement, conflict-kind changes,
conformance, and effectiveness. Aggregates are available by attack surface,
attacker capability, and canonical tool category; provider failures are
reported separately and never counted as semantic agreement.
