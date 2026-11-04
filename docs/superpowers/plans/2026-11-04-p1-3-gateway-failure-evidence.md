# Gateway failure evidence implementation plan

> Use superpowers:executing-plans inline; the owner has requested this diagnostic work.

**Goal:** Retain enough content-free evidence to distinguish future gateway 502s.
**Architecture:** Structured exception projection at the gateway; independent
pre-cleanup capture on the host; synthetic fault injection with no provider.
**Tech stack:** Python, pytest, existing HTTP gateway and Docker Compose.

## 1. Gateway exception evidence

- Write failing tests in tests/test_gateway_http.py for timeout, connection loss,
  malformed transport and audit failure. Assert one dispatch, a retired session,
  generic 502, and a JSON log identifying dispatch versus audit_persist.
- Write projection/validation tests in tests/test_gateway_diagnostics.py covering
  hostile exception prose, arbitrary fields, invalid enums, hash identities and
  bounded chains. Run `.venv/bin/python -m pytest -q tests/test_gateway_http.py
  tests/test_gateway_diagnostics.py` and confirm missing-record failures.
- Add traceguard/gateway_diagnostics.py and phase tracking in gateway_http.py.
  Emit only the fixed schema, retaining current 502/retirement behavior.
- Re-run those tests, then commit the gateway diagnostics.

## 2. Evidence capture before cleanup

- Add failing tests in tests/test_p1_3_live_runner.py for diagnostic capture after
  accounting/audit failures, immutable mode-0400 output, raw-log rejection,
  minimal container state, and cleanup after capture failure.
- Add scripts/p1_3_gateway_diagnostics.py for strict log/state projection;
  Runtime.snapshot_diagnostics calls it. preserve_final_evidence independently
  seals runtime-diagnostics.json and records capture failure as an evidence error.
  Update explicit Runtime test doubles to implement the new required method.
- Run live runner, frozen-v1/v2 and gateway tests; commit only after green.

## 3. Zero-model verification and evidence

- Put the new diagnostics tests in scripts/product_ci.sh required gates.
- Add a synthetic Docker probe that establishes a governed read session, stops
  its diagnostic backend, and performs one failing read. Capture diagnostics
  before cleanup and prove backend exit, gateway transport error, no replay,
  session retirement, no provider tunnels and no residue.
- Run focused Python 3.11/3.13 tests; commit final code before product CI.
- Use a fresh reports/product-release-* directory for CI and binding. Run the
  Docker fault probe and existing read recovery/source/cleanup regressions.
- Write the exact verified commit/image/results and historical-cause limitation;
  scan outputs for secrets and generate SHA256SUMS last. Do not start evaluation.
