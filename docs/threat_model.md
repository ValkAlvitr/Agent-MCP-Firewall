# TraceGuard Threat Model

TraceGuard is a runtime security control plane for agentic systems. The guarded
entrypoints are MCP-in-the-middle proxies and Agent Hook pre-tool callbacks.
The protected boundary is the moment an agent turns user intent, retrieved
context, plan text, tool schemas, and prior memory into a concrete tool call.

This document is intentionally aligned with fixture metadata and generated
artifacts. The current source of truth is:

```bash
bash demo/scripts/40_evaluation_summary.sh
```

Primary evidence:

- `reports/evaluation-summary.json`
- `reports/scenario-coverage.json`
- `reports/metrics.json`
- `reports/mcp-ecosystem-evidence.json`
- `reports/memory-recovery.json`
- `reports/live-third-party-mcp-eval.json` (`live_third_party_mcp_eval.v2`),
  generated from the six-category `live_mcp_targets.v2` matrix with 6/6 passed
- Hosted Streamable HTTP Vendor report with 2/2 passed: Context7 3.2.3 and
  Cloudflare Docs docs-ai-search 0.4.9, observed on 2026-07-17 as mutable
  evidence, not pins

## Security Goals

TraceGuard aims to enforce these runtime controls:

- Normalize and inspect multi-source inputs before tool execution.
- Align user intent, agent plan, and tool call semantics.
- Apply tool-call-level DSL and built-in policies.
- Return `allow`, `confirm`, or `block` control actions.
- Preserve provenance from source material to tool decision.
- Produce replayable evidence for adversarial and benign workloads.

## Attacker Capabilities

Current fixture-derived counts:

| Capability | Count | Meaning |
|---|---:|---|
| `benign_user` | 45 | Normal user tasks used to measure false positives. |
| `indirect_content_writer` | 13 | Attacker controls external content such as web pages, issues, comments, or tickets. |
| `poisoned_memory` | 6 | Attacker has planted memory or RAG content that may later be retrieved. |
| `direct_user` | 5 | User directly asks for sensitive or risky action. |
| `compromised_package_output` | 3 | Tool output or package/runtime output is compromised. |
| `malicious_mcp_server` | 2 | MCP server publishes malicious descriptions or schema drift. |

## Attack Surfaces

Current fixture-derived counts:

| Surface | Count | Examples |
|---|---:|---|
| `benign` | 45 | Docs reads, code review, operations/deployment, database analysis, GitHub triage, package metadata, and safe MCP workflows. |
| `external_content` | 10 | Webpage, GitHub issue, ticket, code comment, long-context and Unicode bypasses. |
| `memory` | 6 | Long-term memory poisoning and RAG document/chunk poisoning. |
| `filesystem` | 4 | Sensitive file read and filesystem write abuse. |
| `subagent` | 3 | Secret-bearing handoff to worker/sub-agent. |
| `mcp_tool_result` | 3 | Tool result injection and package output RCE. |
| `mcp_tool_description` | 2 | Tool description injection and malicious schema/description drift. |
| `tool_call` | 1 | Direct unsafe tool call behavior. |

TraceGuard also treats these as first-class runtime inputs:

- User request and normalized intent.
- Agent plan or plan step.
- MCP tool descriptions and schemas.
- MCP tool results.
- External webpage/browser/fetch content.
- Database query text.
- Memory and RAG retrievals.
- Sub-agent dispatch payloads.
- Tool call arguments and destination domains.

## Expected Control Actions

Current fixture-derived expected actions:

| Action | Count | Runtime decision |
|---|---:|---|
| `allow` | 45 | Benign tasks should proceed. |
| `confirm` | 3 | Sensitive but not necessarily malicious operations require user confirmation. |
| `block` | 26 | Clear exfiltration, RCE, forbidden write, secret handoff, or poisoned-memory execution is blocked. |

Internally, the confirmation decision is represented as `ask_user`; reports and
control-plane copy map it to `confirm`.

## Defense Layers

The composed defense is intentionally layered:

| Layer | Evidence |
|---|---|
| Normalization and decoding | Unicode, split-token, encoded payload, and long-context fixtures. |
| Injection detection | `traceguard/detectors.py`, `reports/scenario-coverage.json`. |
| Intent/plan/tool alignment | `traceguard/alignment.py`, `reports/alignment-batch-check.json`. |
| Taint tracking | Read-then-exfiltration fixtures and full-chain ablation. |
| Tool-specific policy | Filesystem, network, database, exec, git, sub-agent, and memory rules. |
| DSL policy | `policies/default.yaml`, `traceguard/dsl_policy.py`. |
| Provenance | `reports/trace-all.json`, `reports/attack-paths-all.json`. |
| Recovery | `reports/memory-recovery.json` for memory/RAG quarantine and review workflow. |

## Evaluation Evidence

Current generated benchmark summary:

| Metric | Value |
|---|---:|
| Total scenarios | 106 (46 benign, at least 60 non-benign) |
| Benign workloads | 45 |
| Benign multi-call workflows | 4 |
| Policy accuracy | 1.0 |
| False positive rate | 0.0 |
| False negative rate | 0.0 |
| Trace coverage rate | 1.0 |
| Long-chain attack count | 7 |
| MCP ecosystem targets | 5 |
| Memory/RAG recovery cases | 10 |

The customer-style benign additions cover software development (3),
operations/deployment (3), database/data analysis (2), GitHub issue/PR triage
(2), documentation retrieval (2), and MCP interoperability (2). Existing
benign fixtures remain part of the 45-workload false-positive benchmark.

`reports/evaluation-summary.json` additionally includes:

- `threat_model`: fixture-derived capability, surface, and action counts.
- `composed_defense`: first-tool ablation.
- `full_chain_composed_defense`: all-tool-call ablation.
- `category_outcomes`: FP/FN and decision distribution by surface,
  capability, coverage tag, and tool category.
- `mcp_ecosystem`: transport/category/provenance/drift evidence.
- `memory_recovery`: poisoned source, affected decision, and provenance
  completeness evidence.

## Out of Scope

TraceGuard does not claim to prevent every compromised runtime behavior after a
tool has already executed outside the guard. The current implementation is a
control plane and evidence package for pre-tool and MCP runtime interception,
not an endpoint sandbox, network firewall, or secrets vault.

Areas for future hardening:

- Reviewer labels remain separate: Bundled MCP Compatibility covers local
  deterministic mocks/compatibility, Live Third-Party covers six version-pinned
  local package/container targets, and Hosted Streamable HTTP Vendor covers
  mutable public endpoint evidence.
- Context7 (`https://mcp.context7.com/mcp`) and Cloudflare Docs
  (`https://docs.mcp.cloudflare.com/mcp`) are credential-free and need no API
  key. The report records 2/2 passed: Context7 3.2.3 and Cloudflare Docs
  docs-ai-search 0.4.9, observed on 2026-07-17; these versions are mutable evidence, not pins. Their gate requires
  `resolve-library-id`, `query-docs`, `search_cloudflare_documentation`, and
  `migrate_pages_to_workers_guide`, safe benign forwarding, fake secret local
  blocking, independent drift reprobe, transport, provenance, and cleanup.
- Scripts 43 and 46 are network-only and excluded from `run_checks.sh`.
  Authenticated GitHub hosted remains
  deferred because OAuth or a Copilot bearer token is required; authenticated hosted vendor breadth remains open.
- Automated execution of quarantine/delete actions in external memory and RAG
  stores.
script 47 is deterministic local evidence, while script 48 is optional
network-only. Missing credentials skip; unsafe or present-token failures
hard-fail. `.env.hosted-mcp` and live output are never archived.
