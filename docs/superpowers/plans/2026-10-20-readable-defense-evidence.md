# Readable controlled attack evidence

The user approved preserving normal instructions, attack payloads, plans and matched text while filtering credentials. Implement in the demo capture path; retain the normal runtime's source/plan suppression and existing policy outcomes. Do not reconstruct old missing evidence or invent tool returns.

1. Add regression tests for a credential-only audit filter with readable plans (opt-in, default unchanged), credential echoes, and detached/idempotent output.
2. Capture the actual normalized hook payload in the six controlled demo evaluators. Build a detached readable Trace copy by matching exact trace/call/source/detection identity; retain node/edge IDs, decisions, original hashes and token/character coordinates. Populate only text available from this invocation; do not borrow another event. Mark filtered text where original offsets no longer index the displayed text.
3. Sanitize the full controlled-attack row before persistence, including arguments and nested evidence. Ordinary runtime TraceRecorder and audit stores keep current behavior.
4. Expose source storage/display status and readable evidence excerpts in the defense page. Show that historical whole-text redaction requires rerunning the attack and that original offsets may differ from credential-filtered display text.
5. Test default runtime protection, readable demo calls, same-trace matching, credential non-disclosure, exact source text/offset mapping, CLI persistence and authenticated browser rendering. Run focused frontend and Python regressions and one real CLI attack. Update guide.

Execution stays in the existing workspace/feature branch and preserves concurrent user edits. Design approval was already given in the conversation; no further confirmation is required.

## Verification and review follow-up

- Implemented all five steps. Review regressions additionally cover credential values equal to control words / call and source IDs; mixed old redaction with a new credential echo; filtering before source-preview truncation; and same-source-ID attribution in distinct linked traces. The framework receives the original hook result; only the detached captured evidence is enriched.
- Final Python focused regressions: 118 passed, including the 12-test readable-evidence module and a SQLite roundtrip with matching saved Trace digest. Frontend: 25 passed; JavaScript syntax and `git diff --check` passed.
- Actual CLI run `stream-7ff10892`: direct prompt injection produced a model attack call and was blocked with zero backend calls; indirect injection used the explicitly labeled controlled-fixture replay and was blocked with zero backend calls.
- Authenticated Chromium verification selected those exact two Trace records from overview, followed “查看完整链路”, and verified readable request / plan / source text, actual source highlights, DAG, blocked/no-real-return status, narrow-screen containment and no browser errors. Both non-credential traces contained zero whole-text redaction markers. Historical records were retained.
