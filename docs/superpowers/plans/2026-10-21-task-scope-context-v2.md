# Task scope and context v2 implementation plan

> Execute the approved continuation inline with test-driven-development and verification-before-completion. Keep unrelated workspace changes and historical evidence. No commit, push or cloud inference in this task.

**Goal:** Trusted exact task scopes and separate contextual source/call assessment, retaining hard blocks and bound approvals.

**Architecture:** Host-owned immutable scopes feed the existing CallAuthorization interface. Opt-in v2 context payload/verdict gives independent source and call judgments; Runtime merges within locally checked permission. v1 remains byte-compatible for saved replay.

**Tech stack:** Python dataclasses, pytest, existing Runtime/MCP approval and local ONNX tooling.

- [x] Archive current traceguard/tests/policies sources and 117 historical report files into `reports/task-scope-context-v2-20261021`.
- [x] Add `tests/test_task_scope_context.py`: exact scope enables independently worded tasks; changes to task, arguments, tool, server, agent and root cannot reuse; forged source/runtime metadata cannot grant authority; explicit deny and confirmation cannot be bypassed.
- [x] Run `/home/lt/anaconda3/bin/python -m pytest tests/test_task_scope_context.py -q --tb=short` and save failing JUnit before implementation.
- [x] Add `traceguard/task_scope.py` with `TaskScope.for_call(user_intent, call, workspace_root, state='confirmation_required')`, closed matching and shape validation; integrate `task_scopes=()` into Runtime, with denial/mismatch policy and safe explain fields.
- [x] Add v2 parser/payload/runtime tests: benign source + pending call gives ASK; source attack + model in_scope cannot exceed local scope; out_of_scope and hard policies give BLOCK; invalid responses degrade; v1 linked attacks stay blocked; pending MCP does not forward until bound one-use approval.
- [x] Implement versioned prompt/payload/parser in `traceguard/contextual_judge.py`, v2 fusion in Runtime, retaining v1 defaults and source detections.
- [x] Run authorization/context/contracts/path/DSL/taint/binding/MCP/audit regressions, address new failures through red-green tests, then request scoped code review.
- [x] Save final local comparisons in new report directory using original unchanged cases/reviews and v1 saved responses. Do not insert structured scopes derived from expected labels into benchmark inputs. Report v2 stub tests separately from model accuracy.
- [x] Run final full suite with source hashes before/after; compare failures to previous 10 known failures, investigate new failures. Result: 1987 passed, 47 skipped, 10 failed; all failure IDs appeared previously, and runtime/test source hashes stayed unchanged. Existing failures remain unresolved.
- [x] Verify original snapshots/reports unchanged, current code matches measurements, all cases retained. Update usage docs, comparison and handoff with actual results and limitations. All 42 evidence checks passed; 117 historical files unchanged. Final report: `reports/task-scope-context-v2-20261021/comparison.md`.
