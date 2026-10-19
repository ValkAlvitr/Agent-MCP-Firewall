# Reproducible synthetic cross-MCP validation

The approved scope is to turn the external audit harness into a project entrypoint
with configurable paths, fresh output directories, and a DAG/timeline HTML report.
This is engineering validation, not a formal blind score or enterprise deployment.

## Interface and ownership

`demo/run_synthetic_cross_mcp.py --filesystem-server DIR [--out-dir NEW_DIR]`
uses `DIR/package.json` and `DIR/dist/index.js` without changing that server.
The default output is a newly allocated directory under `reports/manual-demo/`.
Explicit output paths must not already exist, even if empty. Configuration errors
exit 2 before creating outputs; failed checks and execution errors exit 1 and leave
an explicit failed report. The entrypoint works from any working directory and
from a source copy without Git. Source provenance records Git availability, dirty
status when available, a source manifest hash, policy hash, runner hashes, and
supplied filesystem package/entrypoint hashes. No frozen data is read.

## Scenarios

Use native `read_text_file` with the real filesystem process and a fresh sandbox;
there is no namespace adapter or reference to older audit materials. A recording
wrapper captures forwarded JSON-RPC requests and preserves parameters. Always
close the process, including on errors.

Separately, use an on-disk synthetic memory record across two independent
TraceGuard runtimes and proxy states. Session 1 retrieves benign memory and allows
it. The fixture replaces the same persisted record between sessions. Session 2
retrieves the poisoned record; its tool result must be withheld with a high-risk
detection. A deterministic child proxy attempts synthetic egress; it must be
blocked before the synthetic network backend runs. No actual network is used.
Also validate that the synthetic network backend accepts a benign direct control,
so zero attack calls are meaningful.

The report must not draw a fabricated causal edge between the filesystem control
and the separate memory attack chain. Memory result detections currently use the
`mcp_tool_result` category; do not relabel them `memory_poisoning`. Parent/child
proxies and separate runtimes share one Python process: no independent process,
model planner, production memory, or real enterprise integration is claimed.

## Artifacts and checks

Write filesystem exchanges/schema/trace, benign and poisoned memory commitments,
memory exchanges/trace, attack paths, sorted timeline, report HTML and report JSON.
Reuse `write_html_report` for the real trace DAG and sequence rendering. Hash all
artifacts except the report itself. Require source span availability, exact
parent/child and MCP/tool chains, completed-result-withheld then blocked execution
statuses, expected external impact target, and DAG endpoint/acyclic integrity.
Tests must reject a blocked-only fallback chain with no detected source result.
Repeated runs with fresh output paths must succeed; existing evidence is immutable.

## Validation

Use unittest integration tests with a clearly identified filesystem process test
double to exercise repeatability, failure reporting, no-Git source copies, path
independence, hashes and rendering. Separately run the entrypoint against the
installed official filesystem 2026.7.10 server. Re-run competition requirements,
acceptance and reporting regressions after implementation.
