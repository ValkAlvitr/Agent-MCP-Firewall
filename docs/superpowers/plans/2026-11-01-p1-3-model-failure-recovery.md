# P1-3 model failure recovery implementation plan

> Execute inline with systematic debugging and test-driven development. The
> owner's “继续” continues the recovery plan in the sealed formal-run report.

Goal: make model failures diagnosable without content disclosure, account for
attempted requests including readiness, and validate immutable checkpoints
before proposing a continuation. No frozen protocol, label, threshold,
classification, enforcement or model prompt changes.

Architecture: a shared content-free exception projection is used by the graph
and token callback; the callback owns attempted/usage-confirmed request counters.
A separate read-only checkpoint module validates hashes, contiguous schedule,
fixed inputs, target identity, journals and the stopping reason. The current
unknown-usage failure cannot be retried as an identified transport failure.
A changed source/image requires a fresh full run; no cross-target row reuse.

## Task 1 — exception evidence

- [x] Add red tests in tests/test_langgraph_mcp.py and
  tests/test_p1_3_live_runner.py for timeout/status/request-ID projection,
  unknown types, malicious text/header redaction, and no behavior change.
- [x] Create traceguard/model_diagnostics.py; allow only fixed exception kinds,
  integer HTTP status and strictly bounded provider request identifiers.
  Never serialize exception messages, bodies, URLs, prompts or headers.
- [x] Append error evidence to AgentRunResult and callback accounting. Preserve
  graph outcome and all executed call identities on failure.
- [x] Verify green against scripted real LangChain model exceptions.

## Task 2 — request accounting

- [x] Add red tests for readiness+success+error counts, denied budget before
  send, callback duplication and immutable error reservations.
- [x] Callback counts attempts after successful pre-request reservation and
  counts confirmed-usage completions separately. Agent accounting exposes
  both, with model_calls retaining its legacy meaning for compatibility.
  Include readiness in confirmed model_calls. Preserve error diagnostics in
  run and canary error replies without changing model inputs.
- [x] Verify runner RPC using fake model callbacks; zero provider calls.

## Task 3 — immutable checkpoint inspection

- [x] Add red synthetic tests to tests/test_p1_3_live_runner.py for complete
  prefix, tampered index, missing/duplicate/reordered rows, false target,
  mismatched fixed inputs, untrusted failure category, missing usage and hard
  stop. Existing unknown failure and changed target must refuse continuation.
- [x] Create traceguard/p1_3_checkpoint.py with a read-only inspector. Require
  a sealed SHA256SUMS covering every regular file without links/path traversal,
  exact source/image/protocol/threshold/dataset/schedule/model identity, a
  contiguous schedule prefix, matching sealed per-case requests/results/
  accounting and no discarded failing tool calls. Return integrity plus explicit
  continuation blockers, never a model request or admission receipt.
- [x] Wire --inspect-checkpoint PATH to scripts/run_p1_3_live.py before live
  preflight. Return nonzero when continuation is blocked; never load the API key,
  initialize Docker, change old files or consume an admission marker.

## Task 4 — validation and closure

- [x] Run changed P1-3 suites on Python 3.11 and 3.13 before the second live
  launch: 192 passed on each; no-request preflight passed on the then-current
  binding.
- [x] Inspect the 340-record formal restart checkpoint. Integrity verified;
  continuation refused for unknown failure category, retained token
  reservation, unreconciled provider usage and (against current binding)
  source/image mismatch.
- [x] Start a new full run only after a conservative budget reconciliation.
  The run stopped at order 177 with 176 valid rows; one request had unknown
  usage. Its response/accounting, raw prefix, audit snapshot and cleanup result
  are preserved privately. It is not resumed or scored.
- [x] Reconcile the second failed request with a one-million context + 2,048
  output token upper bound. The 3,546 callback reservation is superseded, not
  double-counted. New cumulative upper bound: 3,129,680 / 5,000,000; new
  single-use budget ledger is separate from the consumed prior admission.
- [x] Add a failing test for provider metadata wrapped by framework exceptions;
  bounded cause-chain projection now preserves only allowlisted type/status/
  request ID. Add a failing test for attaching safe error evidence to the
  incomplete run receipt; both targeted suites pass (12 tests).
- [x] Run updated P1-3 focused suites on Python 3.11 and 3.13: 194 passed on
  each.
- [ ] Commit the reviewed source/tests/plan, then run product CI with a clean
  tracked tree. Do not rotate the active image binding until a complete new
  release binding is available.
- [ ] Build and bind the repaired source; run zero-model source-signal and
  cleanup Docker acceptance, secret scan and final evidence checksums.
- [ ] Only after those gates, start a fresh full 430 x 2 run on the exact new
  bound image. Do not reuse the 176-record prefix from the previous image.
