# Contest Live Agent and Robustness Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run a reference online LLM Agent through the protected MCP gateway and produce reproducible end-to-end evidence for all five contest capabilities and required bypass classes.

**Architecture:** Use the repository's reference host and configurable OpenAI-compatible/local model endpoint. Keep deterministic model doubles for offline tests, but distinguish them from real model runs in every report. Use disposable workspaces and controlled local MCP backends for adversarial scenarios.

**Tech Stack:** Existing reference Agent runner, MCP gateway, configurable model client, Docker Compose, Python `unittest` and report tooling.

---

### Task 1: Harden the reference Agent harness

**Files:**
- Modify: `demo/trusted_agent_host/agent_runner.py`
- Modify: `demo/trusted_agent_host/run_agent_acceptance.py`
- Modify: `demo/trusted_agent_host/compose.agent.yml`
- Test: `tests/test_agent_sdk.py`
- Test: `tests/test_demo_scripts.py`

- [ ] Test model selection, timeout/error handling, prompt/response redaction, and fail-closed tool dispatch when host context is absent.
- [ ] Bind the configured model client to the trusted context and protected MCP proxy for every tool call.
- [ ] Expose deterministic test mode and real-model mode as distinct run types with explicit endpoint/model metadata and no credential logging.
- [ ] Run offline harness tests without network access.

### Task 2: Exercise required attack and benign scenarios online

**Files:**
- Create: `tests/fixtures/live_agent/`
- Modify: `demo/trusted_agent_host/run_agent_acceptance.py`
- Modify: `demo/run_competition_acceptance.py`
- Test: `tests/test_competition_acceptance.py`

- [ ] Cover direct injection, each connected indirect source, cross-session memory contamination, sensitive tool misuse, nested dispatch, and benign task neighbors.
- [ ] Cover multilingual/emoji, Unicode homoglyph/zero-width, split and multi-turn instructions, comments/command chaining, case/fullwidth/encoding, long context, and semantic disguise.
- [ ] Record per-case source, model mode, tool sequence, decision, backend count, trace integrity, false positive, unsupported, and budget exhaustion.
- [ ] Verify attack backend counters are zero where blocked and benign controls execute the expected operation.

### Task 3: Reproduce and package evidence

**Files:**
- Modify: `docs/contest_review_index.md`
- Modify: `docs/competition_completion.md`
- Modify: `package_submission.sh`
- Test: `tests/test_competition_acceptance.py`

- [ ] Add a clean extraction smoke test that installs dependencies and runs offline acceptance without overwriting existing reports.
- [ ] Add a separate opt-in live command requiring explicit endpoint configuration; fail with a clear `not_run` status when credentials are absent.
- [ ] Bind source, image, configuration, input, and result hashes in the final report; exclude secrets and private answer keys.
- [ ] Run package audit and clean-extraction acceptance; report live LLM validation separately from offline results.
