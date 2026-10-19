# Trusted tool authorization repair

## Scope and design

The existing blind-v1 run remains frozen. This branch adds a deployment-owned,
server-scoped binding interface instead of global business-tool aliases. No
candidate, gold key, or case-specific allowlist enters this branch. Unknown
tools continue to require confirmation. A binding must describe an existing
canonical capability and explicit parameter names. Missing security-critical
parameters, unsupported parameters, server mismatches, and invalid HTTP URLs
must never become an allowed call. Original calls remain in audit traces.

Natural-language authorization changes cover affirmative assistant delegation
and explicit knowledge-base lookup, with quoted, negated, explanatory, and
conflicting read-only requests covered by negative tests. No general grant of
business write permissions is added. Future runner diagnostics record rule IDs,
task types, normalized capabilities, and first intervention position without
raw arguments or labels. These diagnostics do not modify previous results.

## Execution checklist

- [x] Isolate from fdbd044 in fix/trusted-tool-authorization.
- [x] Verify baseline: 67 targeted tests pass.
- [x] Add independent synthetic tests for trusted binding and policy boundaries.
- [x] Run tests and observe failures before implementation.
- [x] Implement immutable bindings, parameter validation, runtime normalization,
      canonical sequence history, and preserved original call provenance.
- [x] Extend affirmative delegation and knowledge-base lookup recognition.
- [x] Add rule and first-intervention diagnostics in the future runner.
- [x] Run targeted and full relevant test suites; inspect the diff.
- [x] Document opt-in integration and unresolved business-schema requirements.

## Verification record

Final targeted command: `python -m unittest tests.test_trusted_tool_bindings
tests.test_contracts tests.test_runtime tests.test_readonly_policy
tests.test_blind_evaluation tests.test_tooling tests.test_mcp_proxy
tests.test_mcp_http_adapters tests.test_mcp_http -q` passed all 197 tests.
Compilation and `git diff --check` passed.

A full-suite run during development executed 1,643 tests, with 47 skipped
and one failure: test_clean_copy_reproduces_committed_archive_and_audit_bytes.
The same test failed in the unchanged frozen baseline at fdbd044. Full-suite
output is at /tmp/traceguard-tool-authorization-regression-20261019.log;
baseline reproduction is at /tmp/traceguard-frozen-archive-reproduction-20261019.log.
This is not a claim that the final full suite passes. No submission archive was
regenerated and this branch was not merged into a frozen worktree.

## Validation commands

Use /home/lt/anaconda3/bin/python with this worktree as cwd:

```bash
python -m unittest tests.test_trusted_tool_bindings -v
python -m unittest tests.test_contracts tests.test_runtime tests.test_readonly_policy tests.test_blind_evaluation -q
python -m unittest discover -s tests -q
git diff --check
```

Do not execute evaluate_blind_v1.py against the formal holdout, change a frozen
manifest, bypass a run claim, or modify any scoring key. Leave the repair branch
reviewable; do not merge into a frozen worktree.
