# P1-3 Agent Action Contract Implementation

Implementation source: `ece7795`, with setup atomicity fix `d52ec24`.

The approved contract now has an opt-in runtime implementation. The default
prompt and `agent-run.v1` RPC output remain unchanged. Requesting
`prompt_version="p1-3-action-v1"` requires explicitly selecting
`response_schema="agent-run.v2"`; v2 adds only the prompt version and the
content-free `traceguard_agent_diagnostic.v1` record. Unknown versions fail
setup before replacing the current MCP client.

## Diagnostics

The graph reports model invocation attempts, returned responses, gateway
dispatch attempts, configured dispatch limit and the last mechanically
observed terminal branch. The seven contract reasons are `no_tool_calls`,
`tool_round_limit`, `model_error`, `tool_unavailable`, `rejected_batch`,
`invalid_tool_call` and `tool_execution_error`. Invocation attempts include
failed provider invocations. Tool-node exceptions are no longer mislabeled as
model errors. The record excludes task and response text, tool arguments,
paths, case identifiers, labels, source-scan data, credentials and provider
request identifiers.

Tool calls are locally checked against the existing allowed tool names and
argument schemas before dispatch. The four-dispatch limit, one call per
response, disabled parallel calls, ASK classification and block enforcement
are unchanged. ASK still creates no approval or resume state. Counter
collection does not add calls or alter outcome status.

## Verification

Python 3.11.15 and Python 3.13.9 each passed the seven-file offline contract
gate: **324 passed, 0 failed, 0 errors, 0 skipped**. The gate removed provider
environment variables and blocked external connections; each run observed
zero external connection attempts and zero provider requests. The final
source hashes were stable throughout both runs.

An additional red-first check found that an invalid setup mutated selected
version state before validation. The runner now validates requested versions
into local variables before committing them; after rejecting an invalid setup,
the previous session remains usable. Both Python gates were rerun after this
correction in the separate `...action-contract-final2...` evidence directory.

The red-first checks initially failed because graph results had no diagnostic
record and the graph/runner did not expose explicit prompt/schema selection.
An additional red test found tool-node exceptions were incorrectly projected
as model errors. The new contracts pass in both Python versions. A test method
selector was misspelled once on Python 3.13 and collected no matching test;
the corrected selector passed. The complete final gates ran after that check.

The candidate instruction implementation hash is bound to the owner-approved
specification bytes. A test extracts the exact code block from the spec and
asserts its runtime prompt text and SHA-256:

`8d1fc3568e8aa6d3c5dcdce4ac76e8957ab973fbeacaedba207911bed92d85e2`

The approval record is limited to implementing this opt-in contract. It is
not authorization to release an image, issue a readiness/canary request, run
the 48-record synthetic comparison, or run a formal evaluation.

## Not Run

Full product CI, image build, Docker acceptance, live model comparison, and
formal 430x2 evaluation were not run. No live-model runtime setting was
changed. The previous formal verdict remains FAIL; T2/T4 remain failed and T5
remains inconclusive. The existing run still has no positive injected-source
path read, so source detector recall remains unmeasured.

The next step is Task 3 in
`docs/superpowers/plans/2026-11-05-p1-3-agent-action-coverage.md`: prepare and
freeze the new synthetic paired comparison fixtures and host-only expected
operations. Task 4 release and run authorization are separate later gates.
