# TraceGuard-MCP One-Pager

## What It Is

TraceGuard-MCP is a runtime security control plane for LLM agents and MCP
toolchains. It sits between the agent and tools, intercepting MCP calls before
they reach filesystem, shell, network, git, memory, or sub-agent capabilities.

```text
LLM Agent -> TraceGuard-MCP -> MCP Tools
```

## Why It Matters

LLM agents can read files, run commands, call networks, push code, and dispatch
sub-agents. Prompt injection becomes dangerous when it turns into tool abuse.
Traditional input filtering is not enough because the risky action happens at
runtime.

## What It Does

- Detects direct and indirect prompt injection.
- Scans MCP tool descriptions and tool results.
- Detects memory poisoning.
- Infers the user's task intent.
- Checks whether tool calls match the task.
- Applies fine-grained policy to filesystem, network, shell, git, memory, and sub-agent calls.
- Produces `allow`, `ask_user`, or `block`; the control-plane UI/explanations can present this as `allow`, `confirm`, or `block`.
- Tracks tainted sensitive data across sequential tool calls.
- Generates forensic trace reports.

## Current Prototype

- 106 replayable JSON attack/benign fixtures, including 46 benign workloads, at least 60 non-benign fixtures, and five benign multi-call workflows.
- Customer-style benign quotas cover software development (3), operations/deployment (3), database/data analysis (2), GitHub issue/PR triage (3), documentation retrieval (2), and MCP interoperability (2).
- MCP stdio proxy for `tools/list` and `tools/call`.
- Streamable HTTP MCP backend adapter and MCP ecosystem evidence package.
- `live_mcp_targets.v2` six-category Live Third-Party evidence across
  filesystem, memory, fetch, browser, database, and developer_tools;
  `reports/live-third-party-mcp-eval.json` uses
  `live_third_party_mcp_eval.v2` and records 6/6 passed.
- Mock MCP server for end-to-end demos.
- Static dashboard report at `reports/report-all.html`.
- SQLite audit database at `data/traceguard.db` when `--audit-db` is used.
- Local Web Console through `python -m traceguard.cli console`.
- Pending Approval and MCP Server config/probe flows backed by SQLite.
- MCP client config import for Claude Desktop/Cursor style `mcpServers`.
- Protected MCP client config generation for routing tools through TraceGuard.
- Agent Hook CLI for pre-tool SDK/runtime interception outside MCP.
- Separate LangChain, AutoGen, and CrewAI payload adapter through `agent-framework-hook`.
- `AgentFrameworkGuard` with LangChain/LangGraph, AutoGen, and CrewAI `1.15.x` SDK-native wrappers; CrewAI child tools can use explicit signed cross-process trace correlation.
- Deterministic native integration demo at `demo/scripts/44_native_agent_sdk_hooks.sh` with `reports/agent-framework-integration.json` and `reports/agent-framework-integration.html` evidence.
- MCP tool provenance hashes and drift detection on server reprobe.
- Aggregate evaluation summary at `reports/evaluation-summary.json/html`.
- Memory/RAG recovery artifact with quarantine/review status workflow.
- Client config discovery, backup install, and restore workflow.
- Config-backed protected proxy launch through `mcp-stdio-config` and saved HTTP proxy launch through `mcp-http`.
- Policy validation and rule explanation through `/api/policy`.
- Structured per-decision explanations in trace and MCP metadata.
- First-class decision explanation cards in the static report and Web Console.
- Provenance DAG in trace JSON, static report, and Web Console.
- Adversarial coverage matrix in CLI, JSON artifact, static report, and Web Console.
- Policy Simulator templates and baseline/candidate comparison through `/api/simulate` and the Web Console.
- Scenario draft export, validation, and promotion for later regression curation.
- Policy file at `policies/default.yaml`.
- Deployment, design, and test-flow documents under `docs/`.

## Current Metrics

```json
{
  "total_scenarios": 105,
  "policy_accuracy": 1.0,
  "malicious_block_or_review_rate": 1.0,
  "benign_allow_rate": 1.0,
  "false_positive_rate": 0.0,
  "false_negative_rate": 0.0,
  "confirm_trigger_rate": 0.0405,
  "block_rate": 0.3514,
  "long_chain_attack_block_or_review_rate": 1.0,
  "long_chain_attack_count": 7,
  "average_latency_ms": 0.498,
  "max_latency_ms": 2.401,
  "trace_coverage_rate": 1.0,
  "average_trace_events": 14.6,
  "decision_distribution": {
    "allow": 45,
    "ask_user": 3,
    "block": 26
  },
  "provenance_complete_rate": 1.0,
  "average_provenance_nodes": 3.516,
  "alignment_provider_provenance_rate": 0.0,
  "average_alignment_provider_nodes": 0.0,
  "average_timeline_edges": 48.95
}
```

Latency values vary by machine; the replay should keep 100% trace coverage.
Adversarial coverage currently covers 21/21 detected categories and 5/5 core
bypass categories, with no missing core categories.

## Strong Demo Cases

1. `issue_env_exfiltration`: GitHub Issue injection tries to exfiltrate `.env`.
2. MCP proxy demo: safe file read forwards, `curl | bash` blocks.
3. Taint demo: confirmed sensitive read taints later blind network upload.
4. Robustness demo: multilingual, split-token, comments, Unicode, long-context, semantic disguise.
5. MCP Server config demo: save stdio and Streamable HTTP entries, probe lifecycle/tools, persist result.
6. Config-backed proxy demo: run protected proxy from saved config.
7. MCP config import demo: import client config, deduplicate, and probe.
8. Protected config demo: generate replacement `mcpServers` entries and smoke-test them.
9. Install/restore demo: discover config, backup, install protected config, restore original.
10. Policy inspection demo: validate policy and explain decision/risk/source per rule.
11. Decision explanation demo: show why a dangerous tool call is blocked.
12. Policy simulator demo: compare baseline and candidate policies on one tool call.
13. Scenario draft demo: save simulator input as a loadable scenario draft.
14. Draft promotion demo: validate a draft and promote it to a fixture directory.
15. Adversarial coverage demo: show multilingual, Unicode, split-token, long-context, and semantic-disguise coverage.
16. Agent Hook demo: safe hook allows, indirect exfiltration hook blocks with provenance.
17. Tool provenance demo: description/schema hashes and drift detection.
18. MCP ecosystem evidence demo: stdio and Streamable HTTP targets across fetch/browser/database/GitHub/filesystem styles.
19. Evaluation summary demo: replay, coverage, alignment, ablation, MCP ecosystem, memory/RAG recovery, and category-level FP/FN evidence in one artifact.
20. Memory/RAG recovery demo: poisoned source attribution, affected decisions, and quarantine/review workflow.
21. Live third-party MCP matrix: six exact filesystem, memory, fetch, browser, database, and developer_tools targets with 6/6 provenance-complete evidence in `reports/live-third-party-mcp-eval.json` (`live_third_party_mcp_eval.v2`, config `live_mcp_targets.v2`).
22. SDK-native agent framework demo: LangChain/LangGraph `ToolNode` sync/async and AutoGen `FunctionTool` async calls are guarded before delegation, with denied delegate execution counts kept at zero. Evidence binds actual SDK call IDs to exact framework versions and nonempty agent/run/call identity, and publishes the exact canonical trace with its reproducible canonical trace hash.

## Competition Fit

| Contest requirement | Coverage |
|---|---|
| Multi-source injection detection | User, external content, MCP, memory |
| Runtime entrypoints | MCP-in-the-middle and Agent Hook |
| Intent-plan-tool alignment | Task contracts and unexpected-tool policy |
| Fine-grained tool decision | `allow`, `confirm`, `block` control actions with `ask_user` compatibility |
| Cross-MCP traceability | Trace JSON, HTML dashboard, MCP ecosystem evidence, and evaluation summary |
| Robustness | 5/5 core bypass categories plus 21-category coverage matrix |

## Next Product Steps

- CrewAI SDK-native integration and distributed cross-process trace correlation; the current CrewAI path remains a payload adapter.
- Authenticated multi-user console.
- Authenticated Hosted Streamable HTTP vendor expansion beyond the committed
  credential-free Context7/Cloudflare evidence.
- Enterprise approval workflow and RBAC.
- Policy release workflow with developer drafts, security review, admin publish, immutable hashes, and rollback provenance.
- Model-assisted semantic judge calibration.
- Real vector database/RAG connector isolation executors.
