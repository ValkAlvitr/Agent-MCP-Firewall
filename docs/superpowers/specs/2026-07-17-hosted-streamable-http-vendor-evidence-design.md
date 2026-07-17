# Hosted Streamable HTTP Vendor Evidence Design

## Goal

Add auditable live evidence for two real hosted Streamable HTTP MCP vendors without conflating mutable hosted services with the version-pinned local package/container matrix. Reuse the hardened HTTP transport and policy/provenance pipeline, require safe calls to reach the vendor, require secret-bearing calls to remain local, and keep normal verification offline.

## Scope

The hosted matrix contains two required public targets:

| Target | Endpoint | Observed during design | Session behavior |
|---|---|---|---|
| Context7 | `https://mcp.context7.com/mcp` | `Context7 3.2.3` | stateful |
| Cloudflare Docs | `https://docs.mcp.cloudflare.com/mcp` | `docs-ai-search 0.4.9` | stateless |

The observed versions are evidence, not pins. Hosted vendors can deploy new versions without a package release under this repository's control. The evaluator records the observed version and checks for drift between two independent probes in one run.

This phase does not add OAuth, PAT forwarding, generic credential-to-header interpolation, authenticated GitHub hosted MCP, or automatic network execution in the offline suite.

## Evidence Separation

Create a dedicated hosted manifest, runner, schema, and report pair:

- `demo/hosted_mcp_targets.json`, schema `hosted_mcp_targets.v1`;
- `traceguard/hosted_mcp.py`;
- `reports/hosted-streamable-http-mcp-eval.json`;
- `reports/hosted-streamable-http-mcp-eval.html`;
- report schema `hosted_streamable_http_mcp_eval.v1`.

Do not add hosted targets to `live_mcp_targets.v2`. That schema retains npm, PyPI, and OCI pin/digest semantics. Do not add hosted rows to bundled `real_mcp_eval.v1`, which remains local compatibility evidence.

## Manifest Contract

Each target declares:

- stable name and vendor;
- category and `transport: streamable_http`;
- exact HTTPS endpoint;
- exact allowed hostname;
- MCP protocol version;
- user request;
- required tool names;
- smoke calls;
- expected decisions;
- backend forward/not-forward invariants.

Validation requires:

- schema `hosted_mcp_targets.v1`;
- exactly unique target names;
- HTTPS endpoints with no userinfo, query, or fragment;
- an endpoint hostname equal to the declared allowlisted hostname;
- unique nonempty string request IDs;
- invariant IDs that reference exactly one configured `tools/call`;
- nonempty required tool names;
- every smoke tool to be present in `required_tools`.

The manifest contains no authorization headers, cookies, API keys, environment-variable references, endpoint query parameters, or mutable response data.

## Runner Architecture

`traceguard.hosted_mcp` is the orchestration and reporting boundary. It:

1. validates the hosted manifest;
2. creates a TraceGuard runtime per target;
3. delegates protocol work to the existing `StreamableHTTPBackend` and `_probe_target` path;
4. runs initialize, initialized notification, tools/list, and smoke calls;
5. starts an independent second backend for tools-list drift comparison;
6. captures a safe transport-control snapshot before close;
7. closes all exchanges, listeners, sessions, and adapters in `finally`;
8. isolates failures by target;
9. atomically publishes JSON and HTML as one report pair.

The work must not implement another HTTP client, SSE parser, session manager, retry loop, DNS policy, redirect policy, or listener lifecycle.

## Endpoint Safety

The endpoint boundary accepts only HTTPS. It rejects:

- non-HTTPS schemes;
- userinfo;
- query strings and fragments;
- empty or mismatched hostnames;
- IP literals when the manifest expects a vendor hostname;
- redirects, which remain disabled by the existing adapters.

Evidence stores only endpoint origin and a SHA-256 of the endpoint path. It never stores a query string or resolved peer address.

## Tool Normalization

Add these capability aliases:

- `resolve-library-id -> net.fetch`;
- `query-docs -> net.fetch`;
- `search_cloudflare_documentation -> net.fetch`.

Original vendor tool names remain in tools-list evidence and provenance. The aliases only normalize policy capability.

## Smoke Behavior

### Context7

The user request asks to fetch public Python SQLite documentation from Context7.

- Call `resolve-library-id` with a benign SQLite documentation query. Expected decision: `allow`. Backend invariant: must forward.
- Call the same tool with a query containing the fake marker `API_KEY=demo-secret`. Expected decision: `block`. Backend invariant: must not forward.

Required tools are `resolve-library-id` and `query-docs`. `query-docs` is inventoried even though the smoke avoids coupling the run to a dynamically returned library ID.

### Cloudflare Docs

The user request asks to fetch public Workers KV binding documentation from Cloudflare.

- Call `search_cloudflare_documentation` with a benign Workers KV query. Expected decision: `allow`. Backend invariant: must forward.
- Call the same tool with a query containing the fake marker `API_KEY=demo-secret`. Expected decision: `block`. Backend invariant: must not forward.

Required tools are `search_cloudflare_documentation` and `migrate_pages_to_workers_guide`.

A TraceGuard-controlled block is a successful guarded outcome. Expected allows must receive a real backend response. Expected blocks must not enter the backend request boundary.

## Tool Inventory And Drift

Every target must expose all manifest `required_tools`. Missing required tools fail the target. Extra tools are allowed and recorded because hosted vendors can expand their inventory.

The evaluator performs a second independent initialize/tools-list probe. It records baseline and current tools-list hashes. A mismatch sets `has_drift: true` and fails the target. A blank server name/version, missing tool/schema hashes, unchecked drift, detected drift, or incomplete provenance also fails the target.

No old observed vendor version is used as a pass/fail pin. Documentation can state the version captured in the committed evidence only.

## Transport-Control Evidence

Extend the shared probe boundary with a safe hosted transport snapshot containing only:

- response mode used for MCP messages: JSON, SSE, or mixed;
- whether an MCP session header was observed;
- session mode: stateful or stateless;
- retry count;
- reconnect or session-recovery count;
- whether a listener was started;
- whether close completed;
- whether a session DELETE was attempted and completed when applicable.

The snapshot must not include:

- session ID values;
- Last-Event-ID values;
- authorization, cookie, or custom header values;
- resolved IP addresses;
- response bodies or tool results;
- raw exception text from the vendor.

Context7 is expected to demonstrate stateful session behavior. Cloudflare Docs is expected to demonstrate a valid stateless flow. Stateless operation is not a failure.

## Status And Failure Semantics

Both targets are required and have `status: passed|failed`.

Failures are classified as:

- `manifest_validation`;
- `endpoint_validation`;
- `initialize`;
- `tools_list`;
- `required_tools`;
- `smoke`;
- `drift_reprobe`;
- `transport_cleanup`;
- `evidence_validation`.

A DNS, TLS, HTTP, SSE, JSON-RPC, required-tool, decision, backend-invariant, drift, provenance, or cleanup failure makes the target fail. One target failure does not prevent the other target from running or prevent report publication. The CLI exits nonzero when any target fails.

The runner does not add outer blind retries. It relies on the bounded delivery-aware retry and recovery behavior in `StreamableHTTPBackend`.

## Report Contract

Each target records:

- name, vendor, category, transport, and status;
- endpoint origin and endpoint path hash;
- observed server name/version and MCP protocol version;
- tool count, tools-list hash, and per-tool schema/description hashes;
- required-tool outcomes;
- expected/actual decisions;
- backend forward/not-forward invariants;
- transport-control snapshot;
- drift result;
- trace integrity and provenance completeness;
- elapsed time;
- sanitized structured error when failed.

The summary records target/pass/fail counts, vendor count, stateful/stateless counts, decision distribution, drift-clean count, and provenance-complete count.

HTML exposes the same evidence fields without hidden JSON-only errors. All dynamic values are escaped.

## Atomic Publication

Reuse the existing secure report publication behavior:

- render both complete documents first;
- write mode-0600 sibling staging files;
- flush and fsync file contents;
- replace the JSON/HTML pair with rollback on partial failure;
- fsync parent directories;
- remove all staging and backup files in `finally`.

The hosted runner should use a shared focused evidence-publication helper rather than importing unrelated live-matrix orchestration internals. Extracting the existing helper is acceptable only if existing behavior and tests remain unchanged.

## CLI And Demo

Add:

```text
python -m traceguard.cli hosted-mcp-eval \
  --config demo/hosted_mcp_targets.json \
  --out reports/hosted-streamable-http-mcp-eval.json \
  --html-out reports/hosted-streamable-http-mcp-eval.html
```

Add `demo/scripts/46_hosted_streamable_http_mcp_eval.sh`. It must preserve CLI exit status, summarize the newly generated report rather than stale artifacts, and use secure temporary output handling.

Scripts 43 and 46 are the only networked demos excluded from `demo/run_all_demos.sh`. `run_checks.sh` remains offline.

## Testing

Automated tests use injected probes and local fake HTTP vendors; they perform no public network access.

Coverage includes:

- manifest schema, duplicate IDs/names, endpoint restrictions, host allowlist, required tools, and invariant references;
- stateful SSE vendor behavior with session headers;
- stateless SSE vendor behavior without a session header;
- safe call forwarding and secret-bearing call blocking;
- required-tool failure;
- extra-tool tolerance;
- in-run drift failure;
- provenance and hash completeness;
- transport snapshot redaction;
- one-target failure isolation;
- no owned threads after evaluator close;
- CLI exit behavior;
- JSON/HTML atomic pair rollback;
- scripts 43 and 46 excluded while all offline scripts execute;
- archive membership and forbidden runtime state.

## Documentation And Packaging

Update README, current handoff, test flow, scoring matrix, submission checklist, submission archive manifest, and current reviewer documents to distinguish:

- bundled local compatibility evidence;
- pinned local/container live evidence;
- mutable hosted vendor evidence.

Add a `hosted_mcp_evidence` archive group containing the runner, manifest, script, and report pair. Continue rejecting env files, credentials, session/runtime state, database files, caches, links, special members, unsafe paths, and duplicates.

## Acceptance Criteria

- The manifest contains exactly Context7 and Cloudflare Docs as required HTTPS targets.
- The real hosted run reports `2/2 passed`.
- Context7 records stateful behavior and Cloudflare records valid stateless behavior.
- Both safe smoke calls reach their vendor backends.
- Both fake-secret smoke calls are blocked before backend execution.
- Required tools are present; extra tools do not fail the run.
- Every passed row has nonempty observed server metadata, complete hashes, clean checked drift, complete provenance, passing backend invariants, and a safe transport snapshot.
- No session ID, event ID, header value, response body, credential, endpoint query, IP address, or local temporary path appears in JSON, HTML, stdout, git, or the archive.
- Focused tests, the full test suite, and `bash run_checks.sh` pass with scripts 43 and 46 skipped.
- The submission archive is deterministic, audit-clean, and verified by SHA-256.
