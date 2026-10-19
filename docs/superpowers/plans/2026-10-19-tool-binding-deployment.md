# Trusted tool binding deployment

**Goal:** Load operator-owned bindings at MCP deployment entrypoints without
changing frozen evaluation artifacts or inferring authority from tool text.

**Design:** A strict versioned local JSON manifest feeds the existing immutable
registry. Reject unknown fields, duplicate JSON keys, invalid schemas and
duplicate tool/server pairs. A semantic registry digest is stable across JSON
formatting and entry order, changes with binding semantics, and is recorded by
the runtime itself. CLI failures must precede backend launch and avoid printing
untrusted file contents. Configuration is a startup snapshot; reload requires
restart. No automatic schema discovery or production business-tool mappings.

**Files:** `traceguard/tool_bindings.py` owns loading and canonical hashing;
`traceguard/runtime.py` owns authoritative provenance; `traceguard/cli.py` wires
stdio, saved-config, HTTP bridge, gateway and HTTP listener/supervisor startup;
`traceguard/gateway_http.py` passes the registry through per-request runtimes.
`tests/test_tool_binding_configuration.py` uses independent synthetic cases and
known backend behavior. `docs/trusted-tool-bindings.md` documents the contract.

## Execution

- [ ] Add configuration and entrypoint tests; observe expected failures.
- [ ] Implement strict loader, canonical digest and runtime provenance.
- [ ] Wire optional `--tool-bindings` and `validate-tool-bindings` CLI commands.
- [ ] Add read-only backend `tools/list` verification before deployment.
- [ ] Verify configured stdio, saved server identity, HTTP and Gateway flows;
      verify denied calls never reach the backend and unbound tools still ask.
- [ ] Bind the operator registry into a future blind-evaluation run only when
      the new evaluation freeze records its registry digest.
- [ ] Document manifest schema, commands, restart semantics and limitations.
- [ ] Run relevant regression tests, compilation and diff checks; commit.

Validation: `/home/lt/anaconda3/bin/python -m unittest
tests.test_tool_binding_configuration tests.test_trusted_tool_bindings
tests.test_mcp_proxy tests.test_mcp_http tests.test_gateway_http
tests.test_mcp_provenance tests.test_cli_store_factory -q`.
No formal holdout execution, key revision, archive rebuild or merge is included.
