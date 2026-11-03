# P1-3 MCP Error Diagnostics Implementation Plan

> **For agentic workers:** Use superpowers:executing-plans for inline execution.

**Goal:** Preserve content-free, per-call MCP failure evidence through the host journal without issuing model requests.

**Architecture:** A pure fixed-schema projector/validator feeds AgentMCPClient results, then the existing runner event journal. The bounded graph and unavailable stop semantics remain authoritative.

**Tech Stack:** Python 3.11/3.13, pytest/unittest, existing Docker Compose offline harness.

## Task 1: Diagnostic projection and client classification

Files: create `traceguard/mcp_diagnostics.py`; modify `traceguard/agent_mcp.py` and `tests/test_agent_mcp.py`.

- [ ] Add fixtures whose result, error prose, HTTP status, and exception type contain synthetic secret sentinels. Check all five fixed categories, invalid isError, standard versus arbitrary JSON-RPC codes, bounded HTTP integers, and clearing after success.
- [ ] Run `uv run --python 3.11 pytest -q tests/test_agent_mcp.py -k Diagnostics` and observe missing evidence failures.
- [ ] Add `error_evidence: dict | None = None` to the result dataclass. Implement fixed-schema projection/validation; attach a diagnostic on every unavailable return. Retain a sanitized transport-only `last_error`.
- [ ] Re-run the client suite; require no text/arguments/metadata in diagnostics and no behavior change to ASK/BLOCK/ALLOW.

## Task 2: Journal propagation and failure stages

Files: `traceguard/p1_3_live_runner.py`, `demo/trusted_agent_host/agent_runner.py`, `scripts/run_p1_3_frozen_v1.py`, and their existing tests.

- [ ] Write red tests for `normalize_tool_event(..., tool_error=diagnostic)`, invalid/extra diagnostic fields, diagnostics attached to completed calls, offline runner RPC and sealed journal, and `failure_stage=agent_result` on unavailable.
- [ ] Run the focused tests and confirm failures before implementation.
- [ ] Validate/copy the optional field only for unavailable events and pass it from the tracked client call. Set `stage = "agent_result"` before completion validation and `stage = "tool_results"` before call-status validation.
- [ ] Verify one client dispatch and one scripted model invocation on tool failure; no error text or diagnostic enters a model tool message. Existing accounting/cleanup/sealing order stays intact.

## Task 3: Synthetic Docker reproduction and release

Files: `scripts/check_p1_3_source_signals.py`, existing source-signal tests, and a new `reports/product-release-p1-3-mcp-diagnostics-20261103/` directory.

- [ ] Extend the scripted fixture to request a synthetic missing file, preserve result/accounting/audit, and independently check failed execution plus no source unit. Assert mcp_tool_error, unavailable, one backend call, zero provider usage, and no second model turn.
- [ ] Run focused suites sequentially on Python 3.11 and 3.13 with JUnit output. Review the diff and commit all source/documentation changes before building.
- [ ] Run `UV_PYTHON=3.11 bash scripts/product_ci.sh --output reports/product-release-p1-3-mcp-diagnostics-20261103`; require all tests, secret scan, and image smoke to pass.
- [ ] Bind the new manifest commit/tree/image and run `check_p1_3_source_signals.py` then `check_p1_3_cleanup.py` with this binding. No live preflight or model run is part of this scope.
- [ ] Independently check project residues; write aggregate README and SHA256SUMS, verify the index from its own directory, and report limitations. Never amend the original attempt or publish labels/content.

The tasks above are an execution checklist. Final completion is recorded by the
new release artifacts; leave source unchanged after the release build.
