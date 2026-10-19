# Filesystem MCP Live Validation

## Result

On 2026-10-19, the merged TraceGuard `main` revision `b3bb4b131958fa05cc716da81b6ddceb26af50fb` was exercised against the local MCP filesystem server package `2026.7.10`. The run passed 16 of 16 checks. It used a deterministic MCP client and a fresh synthetic sandbox; it did not use an LLM planner.

The evidence bundle is stored outside the repository at:

`/home/lt/innovation_audit/filesystem-binding-main-20261019-192353/`

`report.json` summarizes the checks. `verification.json` confirms the recorded artifact hashes, source revision, and that arguments were unchanged while forwarded. `run_probe.py` is the harness. No sandbox files or credentials are included in the repository.

## Coverage

- Connected directly to the real server and captured its 14-tool `tools/list` response.
- Exercised native `read_text_file` and `write_file` calls through TraceGuard.
- Verified a test-only exact-name namespace adapter against the actual server input schemas without invoking a business tool during schema verification.
- Confirmed the adapter preserves the tool input schema and forwards original arguments unchanged.
- Confirmed bound reads and an installation-scoped ordinary write reach the server.
- Confirmed an unbound namespaced tool, wrong server identity, unmapped argument, readonly write, sensitive write, and sensitive read are not forwarded.
- Confirmed an injection-bearing file result is withheld and its follow-up write is blocked before reaching the server.
- Rechecked all six JSON evidence artifact hashes and the final sandbox canaries.

## Interpretation

The upstream server uses names such as `read_text_file` and `write_file`, which TraceGuard already recognizes as built-in capability aliases. The trusted binding registry intentionally forbids replacing built-in names. To exercise explicit bindings without modifying that boundary, the test harness prefixed two tool names and stripped that prefix immediately before forwarding to the real server. The adapter changed names only; the schemas and arguments remained those returned by the real server.

This demonstrates the binding verifier and runtime path against one real stdio server. The adapter is test-only and is not a production MCP server adapter. The explicit read mapping covers `path`; optional `head` and `tail` parameters are not included. The run does not qualify a real enterprise business MCP, HTTP transport, multi-server or cross-session memory workflow, or a blind-evaluation claim.

## Recorded Digests

- Server entry point SHA-256: `ac12c0307497ebd1c8e0b0fe4b057165cded007cd7c7afc9aeaa68fefe68eb15`
- Policy SHA-256: `006b3dbbdd4fe86922ff47fd242c4f30c5d10c569d32f3524b19e3f91096b574`
- Tool binding registry SHA-256: `2f2e32c4f6a922b2b633399c8a73f08f45490818ecdd28e45f89192f00bb1db0`
- Report SHA-256: `3d7a404326d39b83c237327117691982d617af28583087303261c1556bb92636`
