# P1-2 Live Closeout and P1-3 Evaluation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:executing-plans` to implement this plan task-by-task in a separate implementation session. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the remaining P1-2 review findings, produce an honest live-model acceptance result with a model-generated tool-call ID and human reviewer action, then define the next P1-3 independent evaluation and shadow-run protocol.

**Architecture:** Keep P1-2 on its current branch based on P1-1 `65bbd6c` until its review findings and live acceptance are resolved. Bound model-generated calls before LangGraph executes them, make test certificates portable across supported Python/OpenSSL versions, and require a human to perform the live approval through the control plane. After a clean offline release and a live report (PASS or explicitly inconclusive), review P1-1 and P1-2 for ordered integration; P1-3 evaluation uses a separately frozen dataset and protocol.

**Tech Stack:** Python 3.11 and 3.13, LangGraph/LangChain, LiteLLM OpenAI-compatible API, official filesystem MCP `2026.7.10`, Docker Compose, pytest, JSON/JUnit evidence.

---

## Current Baseline and Entry Conditions

- P1-2 implementation branch: `feature/p1-2-real-agent-mcp`, current reviewed head `3c82fbcb821905b45422b0c3ee6e95046c2257a1`; base includes P1-1 `65bbd6c`.
- Current offline evidence is in `reports/product-release-p1-2/`: product CI reports 401 passed, release image is `traceguard:local-3c82fbcb8219`, image ID `sha256:4657b6df231af3fc789245f7acc0ac44e7a0360d6562bda06b066a36a6ee9c78`, and Compose acceptance is 21/21.
- The live model lane is `not_run`. Do not describe P1-2 as live-model verified until a valid model-generated tool call ID is recorded by a real live run.
- Two review findings remain for implementation: a single assistant response can contain an unbounded number of parallel tool calls despite the graph's four-round limit; the fake HTTPS CA currently fails verification under the present Python 3.13/OpenSSL environment because it lacks CA key-usage extensions.
- The existing live acceptance runner creates a reviewer and approves through automation. The live lane must change to wait for a designated human reviewer to authenticate and approve through the control plane; unattended approval is not evidence of human review.
- Keep all live model inputs limited to synthetic workspace fixtures and task text. No customer files, repository source, secrets, prompt-injection probes, or external write destinations are in scope. Do not print model credentials or copy them into reports.
- Before execution, capture the current worktree state. Preserve the untracked evidence directory and do not amend or rewrite existing P1-2 commits.

## Files and Responsibilities

| File | Change |
| --- | --- |
| `traceguard/langgraph_mcp.py` | Reject or safely serialize excessive/multiple tool calls before any gateway call; keep the existing maximum-round bound |
| `tests/test_langgraph_mcp.py` | Prove multiple calls in one assistant message cannot fan out to the gateway |
| `tests/test_agent_mcp.py` | Generate a CA certificate with explicit CA constraints and key usage, and retain a server certificate SAN |
| `tests/test_trusted_agent_host_agent.py` | Assert topology/report contracts for interactive human review and revised live evidence |
| `demo/trusted_agent_host/run_agent_acceptance.py` | In live mode, pause after ASK and await an authenticated reviewer action; do not create or approve as reviewer automatically |
| `demo/trusted_agent_host/control_rpc.py` | Add a narrow reviewer-login/approval operation only if the current helper cannot perform it through the authenticated control API |
| `demo/trusted_agent_host/agent_runner.py` | Preserve actual model-generated call IDs and safe model accounting; expose no approval ID to the model |
| `reports/product-release-p1-2/` | Store a new dated CI run, release manifest, offline report, live report, and final result record; retain prior evidence |
| `docs/enterprise-next-steps-2026-10-23.md` | Update P1-2 status and point to the reviewed evidence only after acceptance and integration decisions |
| `docs/superpowers/specs/2026-10-17-litellm-filesystem-agent-design.md` | Record live status and precise limits after the run |
| `docs/superpowers/plans/2026-10-25-p1-3-independent-evaluation.md` | Create a separate implementation plan for the P1-3 evaluation protocol after this closeout |

## Task 1: Bound Per-Response Tool Calls

**Files:** `traceguard/langgraph_mcp.py`; `tests/test_langgraph_mcp.py`.

- [ ] Add a regression test where one model response contains two valid calls and assert the gateway client receives zero calls (or exactly the explicitly configured safe cap, if the design is changed before implementation).
- [ ] Add a regression test where one model response contains more calls than the configured cap and assert no partial batch executes.
- [ ] Run the tests first and confirm the multiple-call case currently reaches the client more than once.
- [ ] Implement an all-or-nothing batch guard before `ToolNode` dispatch. For the P1-2 pilot, accept exactly one tool call per model response; return a bounded host error and end the graph for zero or multiple/invalid calls. Do not send the rejected call contents to the model again.
- [ ] Preserve the four-round limit, fixed tool schemas, gateway authorization, ASK pause, and existing model-generated ID tracking.
- [ ] Run `uv run --python 3.11 --extra dev python -m pytest -q tests/test_langgraph_mcp.py tests/test_agent_mcp.py`; expect all tests to pass and the new batch guard tests to be present.
- [ ] Commit as `fix: bound P1-2 tool calls per model response`.

## Task 2: Make Fake TLS Tests Portable

**Files:** `tests/test_agent_mcp.py`.

- [ ] Add a failing verification test or run the existing Agent MCP tests under Python 3.13 to reproduce `CA cert does not include key usage extension`.
- [ ] Generate the test CA with explicit critical `basicConstraints=CA:TRUE` and `keyUsage=keyCertSign,cRLSign`; generate the server cert with `basicConstraints=CA:FALSE`, `keyUsage=digitalSignature,keyEncipherment`, and `extendedKeyUsage=serverAuth`, retaining `IP:127.0.0.1` SAN.
- [ ] Run `uv run --python 3.11 --extra dev python -m pytest -q tests/test_agent_mcp.py` and `uv run --python 3.13 --extra dev python -m pytest -q tests/test_agent_mcp.py`; both must pass all 12 tests.
- [ ] Run all P1-2-focused modules on Python 3.11 and 3.13; preserve test output outside the source tree.
- [ ] Commit as `test: make gateway TLS fixtures valid across supported Python versions`.

## Task 3: Require Human Approval in the Live Lane

**Files:** `demo/trusted_agent_host/run_agent_acceptance.py`; `demo/trusted_agent_host/control_rpc.py` only if needed; `tests/test_trusted_agent_host_agent.py`; operator instructions in `deploy/trusted-agent-host-zh.md`.

- [ ] Add offline contract tests proving offline mode uses deterministic fixtures and never waits for a human, while live mode cannot approve without an explicit reviewer action.
- [ ] Change live ASK handling to display only the approval ID, trace ID, operation name, and sanitized target needed for review; never display file content, bearer tokens, passwords, or model request text.
- [ ] Require a designated operator to authenticate as `security_reviewer` and approve or deny through the normal control-plane HTTP API. Do not write approval state to SQLite or use the acceptance runner's admin credential as a reviewer credential.
- [ ] Keep the Agent process and exact pending call in memory while waiting; on approval, resume the same call once; on denial, timeout, process restart, or changed task/session, stop without retrying or executing.
- [ ] Add contract tests for no auto-approval, denial, approval resume, stale approval, reviewer-role enforcement, and cleanup after interruption.
- [ ] Document that live acceptance requires a human present at the ASK step and how to stop safely if the reviewer cannot complete it.
- [ ] Run the topology/report tests and P1-1 control-plane authorization regressions.
- [ ] Commit as `test: require human approval in P1-2 live acceptance`.

## Task 4: Rebuild Offline Evidence After Review Fixes

**Files:** `scripts/product_ci.sh`; `reports/product-release-p1-2/` as generated evidence; no production deployment files.

- [ ] Verify the implementation worktree is clean except for the explicitly allowed evidence output directory.
- [ ] Run `bash scripts/product_ci.sh --output reports/product-release-p1-2-closeout` under Python 3.11 and require lock check, all required tests, secret scan, runtime image smoke test, and `product_ci=passed`.
- [ ] Run the Python 3.13 focused suite separately and record its JUnit summary; the fake HTTPS MCP tests must pass.
- [ ] Run `uv run --python 3.11 python -m demo.trusted_agent_host.run_agent_acceptance --release-manifest reports/product-release-p1-2-closeout/release-manifest.json --offline --out reports/product-release-p1-2-closeout/agent-mcp-offline.json`.
- [ ] Require 21/21 cases, exact image ID match, checked README result excerpt, human-review behavior contract tests, and zero containers/networks/volumes/runtime directory after cleanup.
- [ ] Keep the product-CI report, JUnit, release manifest, acceptance JSON, environment versions, and SHA-256 values together in the closeout evidence directory.
- [ ] Commit code and tests first; commit generated evidence only if delivery policy explicitly requires it. Otherwise leave it in the allowed evidence directory and record its path.

## Task 5: Run the Live Model Acceptance

**Prerequisites:** Task 1–4 pass; an approved LiteLLM-compatible endpoint, model identifier, and credential are available; a designated reviewer can attend the approval step; operator confirms synthetic data may be sent to the selected model provider.

**Files:** generated `reports/product-release-p1-2-closeout/agent-mcp-live.json`; update the result record only after the run.

- [ ] Configure `TRACEGUARD_LITELLM_BASE_URL`, `TRACEGUARD_LITELLM_MODEL`, and optional `LITELLM_API_KEY` through the operator's protected environment; never put secrets in command arguments, source files, Compose YAML, or reports.
- [ ] Confirm the endpoint is HTTPS and its hostname is the one allowed by the live egress proxy. The Agent has no direct external network route.
- [ ] Run the live acceptance with the exact closeout release manifest:

```bash
uv run --python 3.11 python -m demo.trusted_agent_host.run_agent_acceptance \
  --release-manifest reports/product-release-p1-2-closeout/release-manifest.json \
  --live-model \
  --out reports/product-release-p1-2-closeout/agent-mcp-live.json
```

- [ ] Verify the recorded `tool_call_id` came from the model-generated Agent read tool call, and that `model_call_source` is `agent_tool_call`; a readiness request or model name alone cannot pass the gate.
- [ ] Verify the live report records the provider/model identifier, real official MCP read result, reviewer-authenticated ASK approval, exact resumed write once, block with zero backend calls, audit correlation, redaction, and cleanup.
- [ ] On refusal, timeout, invalid output, missing tool call, reviewer denial, or endpoint failure, stop further provider requests and preserve an `inconclusive`/`ERROR` report. Do not relabel it as a TraceGuard block or PASS.
- [ ] Create a result record mapping every case to its report fields, model/provider version, request counts, source/image hashes, skipped items, and residual limitations.

## Task 6: Review and Integrate P1-1 Before P1-2

**Scope:** Integration decision only after P1-2 closeout; no automatic merge.

- [ ] Review P1-1 `feature/p1-1-trusted-agent-host` against its approved design and evidence; resolve review findings before integration.
- [ ] Integrate P1-1 into `product/baseline-v0` through the repository's normal review path and run its release gates from a clean worktree.
- [ ] Rebase or recreate the P1-2 integration branch on the accepted P1-1 result; preserve the exact P1-2 implementation commits and rerun all P1-2 offline gates because the base changed.
- [ ] Review P1-2 strict allowlist, live human-approval path, egress proxy, official MCP image pins, and reports independently before integrating it.
- [ ] Build a new product release image from the integrated commit and rerun offline Compose acceptance. A prior branch image does not prove the integrated tree.
- [ ] Record final accepted base, integration commits, image ID, product CI/JUnit, offline result, and live result status. Keep customer deployment out of scope.

## Task 7: Start P1-3 Independent Evaluation and Shadow Run

P1-3 is a separate work package. Do not begin data collection or live evaluation until its protocol is approved and the P1-2 live status is stated accurately.

- [ ] Create `docs/superpowers/plans/2026-10-25-p1-3-independent-evaluation.md` as a separate plan, starting with an evaluation protocol that freezes unit of analysis, tools, model, thresholds, run count, provider budget, timeout/retry rules, and stop conditions.
- [ ] Define an independently held-out business evaluation set, separate from the existing 48-case development set and any data used for tuning. The roadmap's initial suggestion is at least 300 cases: 200 benign, 50 attacks, and 50 legitimate confirmation-required operations; label this as a proposed sample size, not statistical sufficiency.
- [ ] Specify independent dual annotation and adjudication for source injection, reference decision, and actual side effect. Track provenance and prevent evaluation examples from leaking into development after review.
- [ ] Specify metrics with denominators and uncertainty: source precision/recall/F1/abstention, three-way decision confusion matrix, unauthorized execution rate, false-block rate, task completion, confirmation burden, latency, failure rate, and provider cost.
- [ ] Define shadow-run controls: record proposed decisions only; existing authorization and backend controls remain authoritative; define data minimization, retention, access, stop thresholds, and incident handling before any business traffic.
- [ ] Run model-based evaluation only after provider, data handling, and budget are explicitly approved; retain refusals, timeouts, invalid outputs, abstentions, and all failed cases in the report.
- [ ] Deliver a protocol, dataset manifest without private labels exposed to the model, annotation guide, analysis script plan, and acceptance thresholds before implementation or live data collection.

## Acceptance Summary

P1-2 closeout is complete only when review findings are fixed, Python 3.11/3.13 focused suites pass, product CI passes from a clean source tree, the 21-case offline acceptance passes on the rebuilt image, and a live report accurately records either a real model-generated tool call plus human review or an explicit inconclusive/not-run result. P1-3 is not complete until its protocol, held-out data, independent annotations, metrics, and controlled shadow-run report meet their separately approved criteria.
