# Trusted tool bindings

Business tool names do not automatically identify an authorized capability.
TraceGuard continues to confirm unknown tools. A deployment operator can now
provide exact tool/server bindings to the existing runtime. Do not build these
bindings from an external tool description, a case label, or a suggested plan.
Verify actual implementation behavior and input parameters first.

```python
from traceguard.models import ToolCall
from traceguard.runtime import TraceGuardRuntime
from traceguard.tool_bindings import ToolBinding, ToolBindingRegistry
from traceguard.mcp_proxy import MCPGuardProxy

registry = ToolBindingRegistry((
    ToolBinding(
        tool="corp.open_document",
        mcp_server="company-tools",
        capability="fs.read",
        argument_map=(("document_path", "path"),),
    ),
))
runtime = TraceGuardRuntime(
    policy_path="policies/default.yaml",
    tool_bindings=registry,
)
result = runtime.evaluate(
    "Read README.md.", (),
    ToolCall(
        "corp.open_document", {"document_path": "README.md"},
        mcp_server="company-tools",
    ),
)
assert result.decision.value == "allow"
proxy = MCPGuardProxy(runtime=runtime)
```

The proxy's server identity must come from the configured backend, not an
untrusted call argument. Bindings cannot override built-in tool names or
aliases. They map parameters one-to-one into supported canonical fields;
unmapped fields, missing required values, invalid URLs, and server mismatches
block. There are no wildcard bindings, implicit defaults, discarded parameters,
or automatic expansion of the task allowlist. Path boundaries, sensitive reads,
credential transfer, read-only mutations, injection detection, and session
taints still apply after normalization. The live backend receives the original
request. Audit nodes preserve the original tool and arguments; explanations
include the normalized capability and binding digest.

Supported capabilities are fs.read, fs.write, memory.read, memory.write,
db.query, exec, git.push, net.fetch, and subagent.dispatch. Binding a capability
does not authorize it: for example, git.push remains denied by existing policy.
For memory.read, query must be explicit; for db.query, the actual query must be
available. A remote document identifier is not automatically a local path.
Opaque page, task, database-filter, and object references cannot be treated as
URLs, complete prompts, SQL, or inspected data without a trusted resolver.
Generic MCP routers require operation-level dispatch adapters and are not
granted permissions by a global mcp.invoke alias.

Task recognition additionally covers explicit knowledge-base search and
affirmative assistant delegation. Explanation requests, quoted examples,
negations, and conflicting read-only constraints do not grant delegation.
This remains a conservative parser; arbitrary business workflows require a
separately reviewed authorization design.

## Deploying a local manifest

The MCP CLI entrypoints accept `--tool-bindings /absolute/path/bindings.json`:
`mcp-stdio`, `mcp-stdio-config`, `mcp-http`, `gateway stdio`, `gateway http`,
`gateway-http-listener`, and `gateway-http-supervisor`. Omit the option to keep
the existing unknown-tool confirmation behavior. The option takes a trusted
operator-controlled local file; MCP descriptions and responses cannot supply it.
Agent Hook CLI entrypoints do not load this file. The development evaluator
accepts a local manifest only when paired with a matching synthetic
tools/list-schema fixture, as described below. The frozen blind-v1 evaluator
remains unchanged.

## Development business-tool evaluation

The repository includes an independently authored synthetic workflow corpus
under `tests/fixtures/business_tools/`. It covers benign tool-using workflows
and misuse contrasts for document access, memory, SQL, HTTP, command execution,
Git push and assistant delegation. Its schemas are test contracts only; they
are not copied from or evidence about a vendor server.

Run it from the project root:

```bash
python scripts/evaluate_development_freeze.py \
  --source tests/fixtures/business_tools/cases.jsonl \
  --tool-bindings tests/fixtures/business_tools/bindings.json \
  --tool-schemas tests/fixtures/business_tools/tool-schemas.json \
  --out /tmp/business-tool-development.json
```

When `--out` is omitted, the evaluator writes the versioned
`evidence/datasets/development-freeze-v1-evaluation-v2.json` path and preserves
the historical v1 report.

Bindings and schemas must be supplied together. The schema fixture groups a
tools/list array by exact MCP server identity. The evaluator verifies each
bound tool and mapped parameter before writing a result. Omitting both options
runs the unbound comparison, where unknown business tool behavior remains
conservative. Each case gets an isolated runtime and trace recorder; the case
decision is its first non-allow result. Reports separate benign tool workflows
from source-only controls, compare explicit expected decisions exactly, and
return nonzero when any expectation fails. Empty metric groups have a null rate
and an explicit zero denominator.

This is development feedback only. The output records corpus, policy, schema,
and binding digests. It does not qualify a new blind holdout or establish an
independently audited accuracy claim.

The real local filesystem MCP smoke result and its adapter limitations are
documented in [Filesystem MCP Live Validation](filesystem-mcp-live-validation-2026-10-19.md).

Manifest format (illustrative schema; verify your backend before using it):

```json
{
  "schema_version": "traceguard_tool_bindings.v1",
  "bindings": [
    {
      "tool": "corp.open_document",
      "mcp_server": "company-tools",
      "capability": "fs.read",
      "argument_map": {"document_path": "path"}
    }
  ]
}
```

All shown fields are required. Extra fields, duplicate JSON keys, duplicate
tool/server pairs, unsupported capabilities and invalid argument mappings fail
validation. An explicit empty bindings array is valid and grants no bindings.
The loader reads once at startup; later file edits require a process restart.
An invalid or unreadable manifest stops startup before opening a database,
launching a subprocess or connecting to an HTTP backend.

After saving the manifest above as `/tmp/traceguard-example-bindings.json`, run
these commands from the project root:

```bash
python -m traceguard.cli validate-tool-bindings /tmp/traceguard-example-bindings.json
python -m traceguard.cli verify-tool-bindings \
  /tmp/traceguard-example-bindings.json \
  --mcp-server company-tools \
  --backend-cmd '/path/to/verified-mcp-server --stdio'
python -m traceguard.cli mcp-stdio \
  --tool-bindings /tmp/traceguard-example-bindings.json \
  --mcp-server company-tools --user-request 'Read README.md.' <<'JSONL'
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"corp.open_document","arguments":{"document_path":"README.md"}}}
JSONL
```

This stdio command uses the local EchoBackend and demonstrates authorization and
original-argument forwarding; it echoes the request without reading the file.
For a real stdio server, set `--backend-cmd` to its verified launch command. For
saved server configuration, the binding's mcp_server must equal the stored
server name. For the HTTP listener/supervisor it must be `gateway-backend`.
For `mcp-stdio`, `mcp-http` and `gateway`, it must equal the operator's
`--mcp-server` value. A request argument cannot redefine that identity.

`verify-tool-bindings` starts the declared backend, sends only `initialize`, the
`notifications/initialized` notification and `tools/list`, then exits. It checks
that every operator-bound tool exists exactly once and that every mapped source
argument is present in its JSON Schema properties. It ignores descriptions,
labels and all other prose, and never calls a business tool. A mismatch or
backend failure exits nonzero before the proxy should be launched. This is a
wiring check, not an authorization grant; runtime policy and argument checks
still apply to every later call.

The validator prints `status`, `schema_version`, `binding_count` and
`registry_sha256`. The registry digest hashes schema version plus sorted binding
digests. It identifies validated configuration semantics, not the raw file
bytes: whitespace, object-key order and binding order do not affect it; tool,
server, capability and argument mapping changes do. Runtime explanations and
config provenance nodes include the actual loaded digest and count under
`runtime_context.tool_bindings`, even if incoming event context claims another
configuration. Backend identity/command provenance remains recorded separately.
This digest does not attest the implementation of a third-party tool; retain
and review its source/version and deployment configuration as well.

## Future blind evaluation

The frozen blind-v1 run in the archived holdout worktree remains unchanged and
does not load business bindings. For a new, independently frozen holdout, pass
the same operator manifest to `scripts/evaluate_blind_v1.py`:

```bash
python scripts/evaluate_blind_v1.py \
  --packet /external/holdout/review-packet.jsonl \
  --review-freeze-manifest /external/holdout/review-freeze.json \
  --freeze-manifest /external/holdout/evaluation-freeze.json \
  --tool-bindings /external/deployment/bindings.json \
  --raw-out /external/results/raw.jsonl \
  --seal-out /external/results/raw-seal.json \
  --run-manifest-out /external/results/run-manifest.json
```

The new evaluation freeze must contain `tool_bindings_sha256` equal to the
validated registry digest. The runner refuses a freeze that declares this field
without `--tool-bindings`, or a manifest whose digest differs. The run manifest
records the digest. All packet, freeze, binding and output paths must remain
outside repository worktrees, and this command still claims a freeze only once.
Never add a binding after freezing or reuse an exposed holdout to measure a
changed configuration.

## Diagnostics and evaluation isolation

Future evaluate_case output includes guard_diagnostics (call index, decision,
risk, task type, canonical capability, rule IDs, binding status) and the
zero-based first_intervention_index. It contains no raw argument values or
gold labels. An unprotected case or a fully allowed case has a null intervention
index. The existing first-non-allow episode semantics remain unchanged.

The frozen evaluate_blind_v1.py entry point does not load business bindings.
This change is opt-in through runtime construction, MCPGuardProxy and the MCP
deployment CLI option described above. No
formal holdout was rerun. Previous raw files, manifests, claims, scoring keys,
and score reports remain unchanged. New formal evaluation requires an
independent holdout and a freeze that also binds the deployed registry and
adapters. Do not replace an old evaluation freeze or run seal to accommodate a
changed scoring key.

## Validation

```bash
python -m unittest tests.test_trusted_tool_bindings -v
python -m unittest tests.test_tool_binding_configuration -v
python -m unittest tests.test_contracts tests.test_runtime tests.test_readonly_policy tests.test_mcp_proxy tests.test_blind_evaluation -q
```

Tests use independent synthetic development requests. They check server
scoping, invalid schemas, path traversal, ordinary reads, injection-bearing
sources, database writes, subagent credentials, sensitive-read history, live
MCP two-call compatibility, and a successful read followed by a denied write.
Configuration tests additionally exercise real CLI subprocesses, a backend
process that reads README.md, a local HTTP backend and an authenticated HTTP
Gateway session. Denied calls are checked against backend invocation records.
