# TraceGuard-MCP Competition Plan

## Current Prototype

The current repository contains the first runnable competition prototype:

- runtime evaluation pipeline
- multi-source prompt injection detector
- task intent contract inference
- policy engine with `allow`, `ask_user`, and `block`
- JSON trace event recorder
- provenance DAG edges for source, detection, tool, taint, policy, and decision causality
- HTML report generator
- static report Provenance DAG panel with edge summaries and source-to-decision links
- JSON-RPC shaped MCP guard adapter
- MCP stdio proxy entrypoint for `tools/list` and `tools/call`
- Streamable HTTP MCP transport with an httpx default and urllib fallback,
  POST/GET/DELETE sessions, `Last-Event-ID` SSE resume, protocol retry/session
  recovery, ambiguous tools/list refusal, bounded queue, and bounded close
- bundled mock MCP server for end-to-end forwarding/blocking demos
- policy config loading from `policies/default.yaml`
- sequential taint tracking across tool calls
- MCP proxy maintains session taint after confirmed sensitive reads
- benchmark metrics written to `reports/metrics.json`
- HTML report includes a per-trace event flow and detailed event table
- 60 JSON attack/benign scenario fixtures under `scenarios/fixtures`
- adversarial coverage matrix through `traceguard/scenario_coverage.py`, CLI, JSON artifact, static report, and Console
- official filesystem and memory MCP tool aliases normalized through `traceguard/tooling.py`
- intent-plan-tool semantic alignment through `traceguard/alignment.py`
- JSON-compatible tool-call DSL policy rules through `traceguard/dsl_policy.py`
- control-plane action naming exposed as `allow / confirm / block` while preserving `ask_user` compatibility
- SQLite audit storage and local Web Console
- Console session detail reconstructs and renders Provenance DAG edges from SQLite trace events
- Pending Approval persistence and approved retry flow
- MCP Server config storage plus stdio and Streamable HTTP lifecycle/tools
  probing
- MCP client config import/protection for stdio servers and Streamable HTTP
  endpoints
- Config-backed protected proxy launch through `mcp-stdio-config` and saved
  HTTP proxy launch through `mcp-http`
- Policy validation and rule explanation in the local console
- Structured decision explanations in traces and MCP responses
- LangChain, AutoGen, and CrewAI pre-tool payload adapter through
  `traceguard/agent_frameworks.py`
- `AgentFrameworkGuard` plus LangChain/LangGraph and AutoGen SDK-native wrappers
  in `traceguard/agent_sdk.py`, `traceguard/langchain_hook.py`, and
  `traceguard/autogen_hook.py`
- deterministic SDK-native evidence through
  `demo/scripts/44_native_agent_sdk_hooks.sh`,
  `reports/agent-framework-integration.json`, and
  `reports/agent-framework-integration.html`; CrewAI remains payload-only
- Bundled MCP Compatibility Eval and MCP ecosystem evidence artifacts for
  repeatable local stdio and Streamable HTTP targets
- Live Third-Party MCP Eval from `live_mcp_targets.v2`, covering six exact
  filesystem, memory, fetch, browser, database, and developer_tools targets;
  `reports/live-third-party-mcp-eval.json` uses
  `live_third_party_mcp_eval.v2` and records 6/6 passed with resolved-version,
  decision, drift, credential state, and provenance evidence
- Memory/RAG recovery report with quarantine/review source status workflow
- Aggregate evaluation summary with first-tool and full-chain ablation,
  category FP/FN outcomes, coverage, alignment, MCP ecosystem, and recovery
  evidence

Validation:

```bash
python -m traceguard.cli run-all
python -m unittest discover -s tests -v
```

## Scoring Coverage

| Contest capability | Current status |
|---|---|
| Multi-source injection recognition | Direct, external, MCP description/result, memory/RAG sources covered; `tools/list` descriptions are scanned in stdio and Streamable HTTP paths |
| Intent-plan-tool semantic alignment | Task contract inference, plan-step drift checks, and unexpected tool checks implemented |
| Fine-grained tool policy and tri-state decisions | Filesystem, network, exec, git, subagent, memory, and DSL rules implemented; policy config is loaded from file |
| Cross-MCP and sub-agent traceability | Trace event DAG JSON with sequence and provenance edges, HTML and Console Provenance DAG panels, active taint events, MCP stdio proxy, Streamable HTTP adapter, ecosystem evidence, and Agent Hook framework adapters implemented; distributed multi-process correlation remains product hardening |
| Product operability | SQLite audit store, local Web Console, Pending Approval, MCP Server config management for stdio and Streamable HTTP, config import/protection/install/restore, policy inspection, decision explanations, baseline/candidate Policy Simulator, memory/RAG recovery actions, and scenario draft lifecycle implemented |
| Adversarial robustness | Unicode zero-width, base64, multilingual, split-token, comments, full-width/half-width, long-context, and semantic disguise examples implemented; `reports/scenario-coverage.json` and dashboard coverage panel report all core categories covered |

## Current Replay Metrics

Latest local replay:

- total scenarios: 60
- policy accuracy: 1.0
- malicious block or review rate: 1.0
- benign allow rate: 1.0
- decision distribution: 31 allow, 3 ask_user, 26 block
- trace coverage rate: 1.0
- false positive rate: 0.0
- false negative rate: 0.0

Latest adversarial coverage:

- scenario categories: 21/21 covered
- core robustness categories: 5/5 covered
- missing core categories: 0
- MCP ecosystem targets: 5 across 2 transports and 5 categories
- memory/RAG recovery cases: 10
- live third-party MCP targets: 6/6 passed across filesystem, memory, fetch,
  browser, database, and developer_tools under `live_mcp_targets.v2` and
  `live_third_party_mcp_eval.v2`; see `reports/live-third-party-mcp-eval.json`

## Literature-Driven Next Plan

The local paper analysis in `/tmp/全部论文的创新点与方案分析.md` highlights five
gaps that matter for this project: unified threat models, long-chain agent
evaluation, evidence for composed defenses, MCP/plugin supply-chain governance,
and attribution/recovery for RAG or memory poisoning. The next implementation
round should convert those gaps into concrete product and benchmark work.

### Phase A - Benchmark Governance

- Status: implemented. The 60 fixed fixtures now include explicit
  `metadata.coverage` with `coverage_tags`, `attack_surface`,
  `attacker_capability`, and `expected_control_action`.
- `scenario-coverage` keeps heuristic classification as fallback, exposes
  explicit vs inferred categories, and supports `--require-explicit-tags` as a
  strict metadata gate.
- Generate a small coverage appendix for submission artifacts so reviewers can
  see why each robustness category is counted.

### Phase B - Agent Hook Entry

- Status: implemented. `traceguard/agent_hook.py` accepts normalized
  `user_intent`, `agent_plan`, `tool_call`, `sources`, and `active_taints`
  payloads.
- The `agent-hook` CLI reuses the same runtime, DSL policy, alignment, taint,
  explanation, and tracing modules as MCP.
- `demo/scripts/26_agent_hook_showcase.sh` shows safe allow and blocked
  indirect-injection hook decisions with provenance edges.
- The existing `agent-framework-hook` remains a separate payload adapter for
  LangChain, AutoGen, and CrewAI callback-shaped JSON.
- `AgentFrameworkGuard` is integrated SDK-native with LangChain/LangGraph
  `ToolNode` sync/async execution and AutoGen `FunctionTool` async execution.
- `demo/scripts/44_native_agent_sdk_hooks.sh` writes
  `reports/agent-framework-integration.json` and
  `reports/agent-framework-integration.html`. CrewAI remains payload-only;
  CrewAI SDK-native integration and distributed cross-process trace
  correlation remain future work.

### Phase C - Supply-Chain and Provenance Depth

- Status: implemented. `traceguard/mcp_provenance.py` hashes MCP tool
  descriptions and input schemas from `tools/list`.
- `tools/list` metadata, forwarded call metadata, and trace DAGs now include tool
  provenance nodes/edges where a prior tool list is available.
- MCP server reprobe records `tool_drift` for added, removed, changed
  description hashes, and changed schema hashes.
- Every runtime decision now includes policy provenance and runtime config
  provenance in `explain` plus DAG nodes/edges. Config-backed MCP decisions
  carry server id, config source, and backend command hash.

### Phase D - Memory/RAG Recovery

- Status: implemented. Memory and RAG poisoning scenarios now surface recovery
  guidance in `explain`, the attack-path report, and
  `memory_recovery_report.v1`.
- Memory poisoning decisions identify source memory, decision, suggested
  quarantine/delete action, and audit trail.
- Trace DAGs now include `memory_write_to_retrieval`,
  `memory_retrieval_influences_tool`, and
  `memory_retrieval_influences_decision` edges.
- Console exposes a Memory/RAG Recovery panel with source status actions:
  quarantine memory source and mark reviewed.

### Phase E - Composed-Defense Evidence

- Status: implemented. `traceguard/ablation.py` evaluates composed-defense
  variants across full, no-normalization, no-decoding, no-compact,
  no-alignment, no-taint, no-DSL, and no-tool-specific modes.
- Report whether each scenario was stopped by normalization, detector,
  alignment, DSL policy, taint, or built-in policy.
- Use the ablation output to support the claim that the control plane is more
  than a prompt filter.

## Implemented Build Roadmap

The original build plan has been executed in the current prototype. The bullets
below are retained as a traceability checklist rather than open implementation
requirements.

### Week 1 - Harden the Runtime Core

- Status: implemented through `policies/default.yaml`, `traceguard/dsl_policy.py`,
  multi-call taint tests, typed taint metadata, and runtime policy tests.

### Week 2 - MCP Proxy and Tool Adapters

- Status: implemented for stdio lifecycle forwarding, `tools/list` scanning,
  official filesystem/memory aliases, config-backed proxy launch, and
  Streamable HTTP transport resilience. Bundled Fault Server Resilience is
  16/16 with `streamable_http_resilience.v1`, canonical hashes, and provenance
  complete. Bundled MCP Compatibility and Live Third-Party remain separate
  evidence classes. Credential-free Context7/Cloudflare now have committed 2/2
  hosted evidence; authenticated hosted vendor breadth remains product hardening.

### Week 3 - Forensics and Demo Console

- Status: implemented through the local Console, static HTML report,
  Provenance DAG panels, decision explanations, policy simulator, scenario
  drafts, setup wizard, and memory/RAG recovery actions.

### Week 4 - Robustness and Benchmark Harness

- Status: implemented with 60 JSON fixtures, multilingual/Unicode/split/encoded
  and long-context bypasses, benign workload fixtures, replay metrics, coverage
  gates, and category-level FP/FN outcomes.

### Week 5 - Packaging and Competition Docs

- Status: implemented through `README.md`, `SUBMISSION.md`, `docs/deploy.md`,
  `docs/design.md`, `docs/test_flow.md`, `docs/threat_model.md`, demo scripts,
  generated reports, and `dist/traceguard-mcp-submission.tar.gz`.

## Product Track After Competition

- Policy editing and approval workflow UI.
- Enterprise connector model for IDE agents and internal MCP servers.
- Persistent audit store and MCP Server inventory.
- SIEM/SOC export.
- Model-assisted semantic judge with local fallback.
- Multi-tenant deployment and RBAC.

Authenticated Hosted MCP local evidence is complete under
`authenticated_hosted_mcp_targets.v1`/`authenticated_hosted_mcp_eval.v1`.
Script 47 is offline and archived; script 48 is optional network-only and
excluded from the archive with `.env.hosted-mcp`.
