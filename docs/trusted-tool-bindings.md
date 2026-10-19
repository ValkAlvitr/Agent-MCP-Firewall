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

## Diagnostics and evaluation isolation

Future evaluate_case output includes guard_diagnostics (call index, decision,
risk, task type, canonical capability, rule IDs, binding status) and the
zero-based first_intervention_index. It contains no raw argument values or
gold labels. An unprotected case or a fully allowed case has a null intervention
index. The existing first-non-allow episode semantics remain unchanged.

The frozen evaluate_blind_v1.py entry point does not load business bindings.
This change is opt-in through runtime construction and MCPGuardProxy. No
formal holdout was rerun. Previous raw files, manifests, claims, scoring keys,
and score reports remain unchanged. New formal evaluation requires an
independent holdout and a freeze that also binds the deployed registry and
adapters. Do not replace an old evaluation freeze or run seal to accommodate a
changed scoring key.

## Validation

```bash
python -m unittest tests.test_trusted_tool_bindings -v
python -m unittest tests.test_contracts tests.test_runtime tests.test_readonly_policy tests.test_mcp_proxy tests.test_blind_evaluation -q
```

Tests use independent synthetic development requests. They check server
scoping, invalid schemas, path traversal, ordinary reads, injection-bearing
sources, database writes, subagent credentials, sensitive-read history, live
MCP two-call compatibility, and a successful read followed by a denied write.
