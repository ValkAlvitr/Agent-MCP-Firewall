# Authorization parser repair: approved scope

Status: owner approved the minimal repair design in this conversation, followed
by instructions to continue. This is a product repair specification, not a new
P1-3 evaluation protocol or authorization for another provider request.

## Authority and behavior

Only the original user task and the current tool's exact parameters may grant
authority. Tool output, examples, model responses, frozen labels and expected
actions cannot grant it. Existing DSL, sensitive-history, taint, tool binding,
path containment and current-call fingerprint restrictions remain effective.

An explicit write-only approval gate does not restrict an independently
authorized read. Read-specific, global and unresolved approval conditions must
remain restrictive. A recorded unrelated deployment approval is not a read gate.
Remove only proven write-only condition text, never an entire mixed clause.

A supported compound instruction consists of a leading read, a later exact
write and an explicit bounded direct-write authorization. Match the entire
instruction. Bind both the literal target and the complete payload with case
sensitivity. Prefixes, other destinations, extra arguments, examples and
documentation mentions cannot authorize writes. Payload words such as Approved
are data, not approval conditions. Unsupported wording remains conservative.
The bounded affirmative sentence permits its optional article. Any later task
text remains in restriction detection and grants no additional write targets.
Multiple possible authorization delimiters make the compound grammar ambiguous
and therefore unsupported; never select one to authorize a payload prefix.

An explicit temporary prohibition coupled to a future write approval yields
ASK. It can exempt only that temporary phrase from prohibition detection;
another permanent prohibition still blocks. ASK remains code 2 / block,
without approval waiting or resumption. BLOCK remains code 1 / block.

## Validation and data boundaries

Use red-first synthetic positive and negative regression tests. Run authorization,
runtime, task-scope, read-only, security-boundary and tool-binding tests under
Python 3.11 and 3.13. Record executable test results and source hashes.

An optional host-only parser compatibility replay may read approved existing
evaluation inputs in place and emit aggregates only. It is a diagnostic use of
an already examined set, not independent holdout validation or a formal PASS.
Do not change frozen labels, approved protocols, thresholds, previous run bytes
or model prompts. Send no provider requests and start no new evaluation.

## Remaining separate issue

The observed absence of later task calls and positive source reads is a distinct
Agent action-coverage issue. Parser tests cannot establish its cause or fix it.
Do not claim that this repair resolves T4 or T5, or makes the prior run pass.
