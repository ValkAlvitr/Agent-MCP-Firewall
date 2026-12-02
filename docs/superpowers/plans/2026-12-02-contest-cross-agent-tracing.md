# Contest Cross-Agent Tracing Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Produce complete, attributable traces across multiple MCP servers and nested child Agents, including source spans, execution states, and affected resources.

**Architecture:** Propagate signed correlation identifiers and explicit parent-child edges through existing Trace fragments. Validate graph integrity at merge time and render only redacted evidence in reports.

**Tech Stack:** Existing `TraceRecorder`, SQLite audit store, attack-path reconstruction, HTML renderer, Python `unittest`.

---

### Task 1: Propagate cross-process correlation safely

**Files:**
- Modify: `traceguard/agent_sdk.py`
- Modify: `traceguard/mcp_stdio.py`
- Modify: `traceguard/tracing.py`
- Test: `tests/test_agent_sdk.py`
- Test: `tests/test_synthetic_cross_mcp.py`

- [ ] Test two-level child dispatch across two MCP servers with stable session, parent call, child run, and trace IDs.
- [ ] Add authenticated correlation propagation and reject mismatched or duplicate event identities.
- [ ] Persist pending edges idempotently and merge forward references across independently produced fragments.
- [ ] Run tracing, SDK, and cross-MCP tests.

### Task 2: Validate source-to-impact graph semantics

**Files:**
- Modify: `traceguard/attack_paths.py`
- Modify: `traceguard/reporting.py`
- Test: `tests/test_attack_paths.py`
- Test: `tests/test_reporting.py`

- [ ] Test source span ownership, complete tool request/result pairs, blocked versus completed effects, and impacted file/domain/repository attribution.
- [ ] Reject or report dangling edges, cycles, reordered events, missing spans, and redaction failures instead of emitting a misleading complete path.
- [ ] Preserve tokenizer identity and distinguish character/byte offsets from model-token offsets.
- [ ] Render the verified DAG and timeline with explicit incomplete-evidence states.

### Task 3: Verify persisted end-to-end trace

**Files:**
- Modify: `demo/run_synthetic_cross_mcp.py`
- Modify: `tests/test_competition_acceptance.py`
- Modify: `docs/contest_review_index.md`

- [ ] Exercise a memory-source event, parent Agent, nested child, multiple MCPs, blocked egress, and benign control through independent runtimes.
- [ ] Reload the trace from persistent audit storage and compare graph, timeline, backend counts, and hashes with the in-memory result.
- [ ] Run acceptance and document which nodes are real services versus local test services.
