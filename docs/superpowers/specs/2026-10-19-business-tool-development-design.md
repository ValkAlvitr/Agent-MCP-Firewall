# Business Tool Development Evaluation Design

## Goal

Measure business-tool workflows against the existing conservative TraceGuard
policy after operator-owned tool bindings normalize verified MCP tools into
supported capabilities. This is a development evaluation; it does not reuse or
change the exposed blind-v1 holdout.

## Design

- Keep the existing `traceguard.tool_bindings` registry and exact-server schema
  verifier as the authority boundary. Bindings and per-server tools/list schema
  fixtures must be supplied together. Tool descriptions never grant authority.
- Evaluate each case with a fresh runtime and recorder. The case decision is
  the first non-allow result; later steps cannot erase an earlier intervention.
- Preserve `plan_step` and `agent_id` from each tool call.
- Support exact expected decisions (`allow`, `ask_user`, `block`) alongside the
  legacy malicious-intervention expectation. Report benign tool workflows
  separately from source-only detector controls.
- Represent empty metric denominators as null with explicit numerator and
  denominator. Write the report on expectation failures and return nonzero.
- Record input, policy, schema, and registry hashes. Keep raw tool arguments out
  of diagnostics.
- Add independently authored synthetic contracts for multi-server business
  tools. They are development fixtures, not vendor attestations or formal
  holdout evidence.

## Boundaries

No default policy widening, blind-v1 material edits, external network access,
real tool execution, or formal accuracy claim. Unbound tools remain subject to
current unknown-tool behavior. The fixture schema verifier checks wiring only;
runtime controls remain authoritative.

## Acceptance

Regression tests cover first intervention, exact decisions, trace isolation,
plan preservation, zero denominators, nonzero CLI failures, paired binding and
schema inputs, server/schema mismatch rejection, and source-only grouping. The
synthetic corpus contains tool-using benign cases and explicit overreach
controls across filesystem, database, memory, HTTP, execution, and delegation.
