# Contest Source Adapters Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Normalize direct, retrieved, external-resource, and MCP content into attributable sources before the Agent can use them.

**Architecture:** Add a narrow source-ingestion contract over the existing `ContextSource` model and preserve source identity, trust, delivery state, hashes, and transformation metadata. Keep connectors independent of detection and policy evaluation.

**Tech Stack:** Python 3.10+, dataclasses, existing TraceGuard models and `unittest`.

---

### Task 1: Define a validated source-ingestion contract

**Files:**
- Create: `traceguard/source_adapters.py`
- Modify: `traceguard/models.py`
- Test: `tests/test_source_adapters.py`

- [ ] Test valid/invalid delivery states (`delivered`, `withheld`, `truncated`, `unknown`), source identity, empty content handling, and stable content hashes.
- [ ] Implement an adapter input record and conversion to `ContextSource`; retain raw-source kind, origin ID, delivery state, byte/character lengths, and transformations without storing credentials in metadata.
- [ ] Verify metadata cannot override reserved provenance fields and malformed records fail closed.
- [ ] Run the focused adapter tests and model serialization tests.

### Task 2: Connect existing ingestion paths

**Files:**
- Modify: `traceguard/rag_guard.py`
- Modify: `traceguard/mcp_stdio.py`
- Test: `tests/test_rag_connector.py`
- Test: `tests/test_mcp_proxy.py`
- Test: `tests/test_competition_requirements.py`

- [ ] Test that retrieval hits, MCP descriptions, and MCP results preserve their source type, delivery state, and provenance ID through the common adapter.
- [ ] Route those paths through the common conversion while preserving current trace fields and backward-compatible report output.
- [ ] Test withheld/truncated/unknown source states cannot be treated as clean input for a later side effect.
- [ ] Run the focused suites and the five-capability acceptance command.

### Task 3: Demonstrate multi-source coverage

**Files:**
- Create: `tests/fixtures/source_adapters/`
- Modify: `demo/run_competition_acceptance.py`
- Modify: `docs/competition_completion.md`
- Test: `tests/test_competition_acceptance.py`

- [ ] Add safe fixtures for URL/document, IDE/code, issue/email, tool description/result, and cross-session memory records, each paired with a benign neighbor.
- [ ] Make acceptance output report source family, decision, execution status, and whether the connector was local, synthetic, or externally integrated.
- [ ] Verify all fixture attack cases block before backend and all benign controls retain expected forwarding.
- [ ] Run the complete competition acceptance and record unsupported source families explicitly.
