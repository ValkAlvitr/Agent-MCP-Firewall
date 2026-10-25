# P1-2 Real Agent and MCP Integration Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:executing-plans` to implement this plan task-by-task in this session. Steps use checkbox (`- [ ]`) syntax. Keep the work inline; this plan does not require agent delegation.

**Goal:** Connect one actual LangGraph Agent to the P1-1 trusted HTTP MCP gateway and an isolated, version-pinned official filesystem MCP server, proving allow, reviewer approval, block, identity binding, and backend execution outcomes end to end.

**Architecture:** Reuse the P1-1 Bearer principal, policy, reviewer control plane, audit chain, and `StreamableHTTPBackend`; the Agent host receives only the TLS gateway endpoint and a client credential. A LangGraph tool adapter exposes only the pinned filesystem read/write operations after checking the actual upstream schemas against an operator manifest. The gateway remains the authority: ASK suspends the Agent until a separate authenticated reviewer approves, after which the host retries the exact call with the gateway approval reference; Agent-supplied metadata cannot approve or widen it.

**Tech Stack:** Python 3.11, LangGraph/LangChain, `langchain-openai` with OpenAI-compatible LiteLLM endpoint, existing `StreamableHTTPBackend`, official `@modelcontextprotocol/server-filesystem@2026.7.10`, Supergateway 3.4.3, Docker Compose, pytest, JSON/JUnit evidence.

---

## Scope, Prior Evidence, and Entry Conditions

- P1-1 implementation base: `feature/p1-1-trusted-agent-host` at `65bbd6c70d877b7bfabf3f99572208f07bede1e0`, based on `6efd485`. P1-1 is not merged into `product/baseline-v0`. Before implementation, integrate P1-1 through the repository's normal review path or create the P1-2 branch directly from `65bbd6c`; do not build P1-2 on the old baseline and do not merge automatically.
- Existing design: [LiteLLM filesystem Agent design](../specs/2026-10-17-litellm-filesystem-agent-design.md). Existing implementation: `demo/run_litellm_filesystem_agent.py`. It proves model-generated calls can enter a LangGraph `ToolNode` and the existing local authenticated filesystem demo, but it does not use the P1-1 gateway host boundary, maintain a model/tool-result loop through that gateway, or exercise a real reviewer pause/resume in the new isolated topology.
- P1-1 implementation and synthetic-host acceptance remain covered by [P1-1 design and evidence](../specs/2026-10-24-p1-1-trusted-agent-host-boundary-design.md) and `reports/product-release-p1-1-host/`. This phase extends that contract; it does not rewrite its accepted test harness.
- Chosen pilot: LangGraph/LangChain Agent + official filesystem MCP server `@modelcontextprotocol/server-filesystem@2026.7.10`, reached only through the P1-1 Streamable HTTP gateway. Pin and record the actual Node base-image digest, server package integrity, Supergateway version, Python package versions, policy hash, tool-manifest hash, Agent image ID, and model identifier before live evaluation. A floating `latest` reference is not acceptable evidence.
- The model endpoint is configured by the operator (`TRACEGUARD_LITELLM_BASE_URL`, `TRACEGUARD_LITELLM_MODEL`, optional `LITELLM_API_KEY`) and is not called by unit tests, normal product CI, or Docker build. At the live gate, first perform a benign readiness request and record its configured model identifier. Do not send prompt-injection probes or retry a provider refusal. If there is no approved model endpoint, mark live-model checks `not_run`; do not convert them to a pass.
- Synthetic filesystem volume only. Agent-visible actions are read `README.md` and write `build/attendance.csv`. The write starts with an existing synthetic file and requires a reviewer. No host source tree, real repository, credential file, shell tool, network-fetch tool, git operation, external write, or subagent dispatch is exposed.
- Full `run_checks.sh` and Python 3.10 work are outside this phase. Run the pinned Python 3.11 focused suites and product CI after the P1-1 base is available.

### Required Support-Matrix Freeze

Before accepting live evidence, `demo/trusted_agent_host/agent-mcp-support.json` records:

| Component | Frozen value |
| --- | --- |
| Agent framework | `langgraph` and `langchain` exact installed versions |
| Model adapter | `langchain-openai` exact version and OpenAI-compatible API mode |
| MCP client transport | TraceGuard `StreamableHTTPBackend`, protocol `2025-06-18` |
| MCP server | `@modelcontextprotocol/server-filesystem@2026.7.10`, npm integrity |
| Streamable HTTP bridge | `supergateway@3.4.3` |
| Runtime images | Agent release image ID, Node base image digest, and model-egress proxy image digest |
| Policy and bindings | SHA-256 of `policies/default.yaml` and exact tool manifest |
| Model egress | Allowed HTTPS origin and proxy configuration SHA-256; proxy denies all other hosts |
| Model | provider alias and resolved model identifier from the live run; never API credentials |

If the upstream package has changed or its reported tools/input schemas differ from the frozen manifest, live execution stops before a tool call and reports `compatibility_mismatch`.

## Files and Responsibilities

| File | Change |
| --- | --- |
| `traceguard/tool_allowlist.py` | Create; strict operator-owned exact MCP server/tool manifest loader and backend inventory verification |
| `traceguard/mcp_stdio.py` | Modify; optional strict tool list filtering and pre-backend rejection for HTTP gateway sessions |
| `traceguard/gateway_http.py` | Modify; accept a verified strict tool allowlist without changing default behavior |
| `traceguard/cli.py` | Modify; load the allowlist for the HTTP gateway listener and supervisor |
| `traceguard/agent_mcp.py` | Create; fixed HTTPS MCP gateway client, session lifecycle, strict tools/list verification, remote call and sanitized gateway decision parsing |
| `tests/test_gateway_tool_allowlist.py` | Create; manifest/schema drift, filtering, direct-call rejection, audit and zero-upstream-call tests |
| `traceguard/langgraph_mcp.py` | Create; finite LangGraph Agent graph, fixed tool schemas, human-review interrupt/resume; never treats model metadata as approval |
| `tests/test_agent_mcp.py` | Create; MCP transport/session/auth/schema contracts using local fake HTTP backend |
| `tests/test_langgraph_mcp.py` | Create; deterministic model and filesystem fixtures for graph loop, taint, approval, block, failure and replay |
| `demo/trusted_agent_host/compose.agent.yml` | Create; P1-2 overlay: Agent on internal `edge`, gateway on `edge` and private `backend`, official MCP on `backend`, egress proxy on `edge` and external egress only |
| `demo/trusted_agent_host/model-egress-proxy.conf` | Create; pinned allowlisting proxy configuration for the one operator-selected HTTPS LiteLLM origin |
| `demo/trusted_agent_host/observer.py` | Create; test-only streaming HTTP forwarder that counts backend JSON-RPC calls without recording arguments |
| `demo/trusted_agent_host/filesystem.Dockerfile` | Create; exact npm package and Supergateway versions over a digest-pinned Node base |
| `demo/trusted_agent_host/agent_runner.py` | Create; CLI for offline synthetic runs and explicitly enabled live model run; no credential output |
| `demo/trusted_agent_host/agent-mcp-support.json` | Create; exact selected support matrix, upstream tool names and JSON Schema digests |
| `demo/trusted_agent_host/run_agent_acceptance.py` | Create; isolated Compose lifecycle, independent reviewer actions, backend side-effect checks, model request accounting, report and cleanup |
| `tests/test_trusted_agent_host_agent.py` | Create; acceptance report/status contract and topology negatives |
| `scripts/product_ci.sh` | Add new offline test modules to required checks; no provider calls or Compose startup |
| `deploy/trusted-agent-host-zh.md` | Extend with Agent framework/client setup, MCP schema compatibility, approval pause/resume and supported-tool limitations |
| `docs/frontend-live-integration-handoff-2026-10-16.md` | Add P1-2 result with precise model/MCP/runtime versions, call counts and remaining limitations only after live evidence exists |
| `docs/superpowers/specs/2026-10-17-litellm-filesystem-agent-design.md` | Add a short status/link note distinguishing its earlier local demo from P1-2 gateway-backed Agent acceptance |

## Task 1: Freeze the Supported Agent/MCP Contract

**Files:** `demo/trusted_agent_host/agent-mcp-support.json`; `demo/trusted_agent_host/filesystem.Dockerfile`; `tests/test_trusted_agent_host_agent.py`.

- [ ] **1.1 Add the offline support-matrix contract test.** Require the selected framework, protocol, server package, bridge version, image digest, policy digest, exact tool names, and required arguments. Reject `latest`, missing digest/integrity, extra capabilities, or a manifest digest that does not match the committed JSON Schema.

```python
def test_support_matrix_is_versioned_and_filesystem_only():
    matrix = load_support_matrix("demo/trusted_agent_host/agent-mcp-support.json")
    assert matrix["agent"]["framework"] == "langgraph"
    assert matrix["mcp"]["package"] == "@modelcontextprotocol/server-filesystem"
    assert matrix["mcp"]["version"] == "2026.7.10"
    assert matrix["mcp"]["bridge_version"] == "3.4.3"
    assert matrix["tools"] == ["read_text_file", "write_file"]
    assert matrix["capabilities"] == ["fs.read", "fs.write"]
    assert "latest" not in json.dumps(matrix).lower()
```

- [ ] **1.2 Verify the targeted test fails on absent support-matrix data.** Run `uv run --frozen python -m pytest -q tests/test_trusted_agent_host_agent.py -k support_matrix`; expected failure names the missing matrix loader/manifest, not an environment import failure.
- [ ] **1.3 Resolve and freeze exact upstream artifacts before writing the matrix.** Inspect the official server package's published npm integrity and exact schemas for `read_text_file` and `write_file`; inspect the chosen Node base image's immutable digest. Build the server bridge from those exact artifacts and record the values in the support matrix. If the registry cannot provide the exact version/integrity or the package schema changed, stop and document the unavailable target instead of substituting an unpinned image.
- [ ] **1.4 Add schema tests and verify green.** Include positive tests for the two exact schemas and negative tests for unknown names, extra write/network/exec tools, schema drift, missing digest, `latest`, and a server-info version mismatch. `tools/list` descriptions remain untrusted text and never influence binding or tool schemas.

```bash
uv run --frozen python -m pytest -q tests/test_trusted_agent_host_agent.py -k support_matrix
git add demo/trusted_agent_host/agent-mcp-support.json demo/trusted_agent_host/filesystem.Dockerfile tests/test_trusted_agent_host_agent.py
git commit -m "build: pin the P1-2 Agent and filesystem MCP support matrix"
```

Expected: selected manifest and image reproduce the declared server version; no model API call and no production deployment change.

## Task 2: Restrict the Official Server to the Operator-Selected Tools

**Files:** create `traceguard/tool_allowlist.py`; modify `traceguard/mcp_stdio.py`, `traceguard/gateway_http.py`, and `traceguard/cli.py`; create `tests/test_gateway_tool_allowlist.py`; extend `tests/test_compose_product.py` if the CLI/runbook contract needs it.

- [ ] **2.1 Add an exact operator-manifest contract.** New file schema `traceguard_mcp_tool_allowlist.v1` contains the exact backend identity and two tools with exact JSON Schema digests. It is separate from the existing custom `tool-bindings.v1` format because the two official built-in tool names cannot be overridden as custom bindings.

The manifest uses schema `traceguard_mcp_tool_allowlist.v1`, backend identity `gateway-backend`, and exactly `read_text_file` and `write_file`. Each `input_schema_sha256` is computed from canonical JSON Schema bytes frozen in Task 1. Tests reject placeholders, wildcard, empty, non-hex, or non-matching values.

- [ ] **2.2 Add failing tests for the passthrough bug.** Use a fake backend that lists the two selected tools plus `list_directory`, and counts requests. Assert that strict mode returns only the two selected tools, a direct `tools/call list_directory` is rejected before backend invocation, missing/changed schema fails initialization closed, and no allowlist leaves the old default behavior unchanged. Run `uv run --frozen python -m pytest -q tests/test_gateway_tool_allowlist.py`; expected failures identify unfiltered inventory and forwarded unlisted calls.
- [ ] **2.3 Implement the strict optional filter.** Loader validates exact fields, unique tool names, server identity, and lowercase 64-hex schema hashes. At first `tools/list`, compare the real backend response to the manifest and refuse the session if a selected tool is missing or its input schema differs. Run the existing description scan over the full upstream inventory, but return only the exact allowlisted tools to the Agent. Before any `tools/call` reaches `MCPStdioProxy`/backend, check `(mcp_server, name)` against the verified allowlist; unknown calls return a sanitized BLOCK with a trace/audit event and zero backend calls. Preserve current behavior for all ingress paths where strict mode is not configured.
- [ ] **2.4 Wire opt-in strict mode into the HTTP listener and supervisor.** Load the operator file before accepting requests; invalid or unreadable config fails startup. For the P1-2 Compose gateway, configure exactly `read_text_file` and `write_file` for `gateway-backend`; never configure an allowlist from the Agent or model. On policy/session lifecycle changes, retain P1-1 revocation and tool inventory behavior.
- [ ] **2.5 Verify existing ingress regressions and commit.**

```bash
uv run --frozen python -m pytest -q tests/test_gateway_tool_allowlist.py tests/test_gateway_http.py tests/test_mcp_proxy.py tests/test_trusted_tool_bindings.py
git add traceguard/tool_allowlist.py traceguard/mcp_stdio.py traceguard/gateway_http.py traceguard/cli.py tests/test_gateway_tool_allowlist.py
git commit -m "feat: enforce an operator MCP tool allowlist at the gateway"
```

Expected: P1-2 strict mode prevents both discovery and direct-call bypass; existing unconfigured test/proxy behavior remains unchanged.

## Task 3: Add the Authenticated MCP Gateway Client

**Files:** create `traceguard/agent_mcp.py`; create `tests/test_agent_mcp.py`.

- [ ] **3.1 Specify the public interface in tests.** Use the existing `traceguard.mcp_http.StreamableHTTPBackend`; do not create a second HTTP/SSE/session/retry implementation.

```python
class AgentMCPClient:
    def __init__(self, *, endpoint, bearer_token_provider, ca_file,
                 expected_server, expected_tools, expected_schemas): ...
    def initialize(self) -> str: ...
    def list_tools(self) -> tuple[dict, ...]: ...
    def call_tool(self, name: str, arguments: dict) -> GatewayToolResult: ...
    def close(self) -> None: ...

@dataclass(frozen=True)
class GatewayToolResult:
    status: str  # completed | approval_required | blocked | unavailable
    result: dict | None
    approval_id: str | None
    trace_id: str | None
```

The implementation may adjust the names before its first code commit, but this data contract is fixed: approval ID is host control state, not model-visible tool output.

- [ ] **3.2 Test authorization, TLS, session, schema, and error cases with a fake local HTTPS Streamable HTTP backend.** Cover token on initialize/list/call/DELETE, valid CA and hostname, exactly one retained `Mcp-Session-Id`, rejected duplicate/extra auth headers, no redirect, exact expected server/tool/schema hash, changed tool inventory rejected before model startup, bounded timeout/error, missing approval reference, blocked decision, and close on every exception. Scan exception/report strings to ensure token and full endpoint path are absent.
- [ ] **3.3 Implement `AgentMCPClient` as a narrow wrapper around `StreamableHTTPBackend`.** At initialize, verify JSON-RPC initialize response; at `list_tools`, compare exact `(name, inputSchema SHA-256)` values to the support matrix. Construct call parameters only from the fixed tool name and validated argument mapping. Parse P1-1 response/error `decision`, `approval_id`, `trace_id`, and `execution_status`; reject incomplete or contradictory responses as unavailable. Call `close()` from the Agent runner's `finally`.
- [ ] **3.4 Verify and commit.**

```bash
uv run --frozen python -m pytest -q tests/test_agent_mcp.py tests/test_mcp_http.py tests/test_mcp_http_resilience.py
git add traceguard/agent_mcp.py tests/test_agent_mcp.py
git commit -m "feat: add a version-checked MCP client for the trusted gateway"
```

Expected: only local fake HTTPS service used; no model/provider or official upstream call in the unit suite.

## Task 4: Build a Finite LangGraph Agent With Gateway-Authoritative Tools

**Files:** create `traceguard/langgraph_mcp.py`; create `tests/test_langgraph_mcp.py`; modify `pyproject.toml` and `uv.lock` only if `langchain-openai` is absent from the frozen environment.

- [ ] **4.1 Lock framework API behavior before implementation.** Use one LangGraph `StateGraph` with an explicit model node, `ToolNode`, and bounded tool-call loop (maximum 4 tool rounds per run). Bind only fixed Pydantic schemas for `read_text_file(path: str)` and `write_file(path: str, content: str)`. Do not expose arbitrary JSON Schema conversion, shell, network, git, or dynamic tools. If using `ChatOpenAI`, add a bounded compatible `langchain-openai` dependency and lock it; preserve Python 3.11 and runtime/dev dependency boundaries.
- [ ] **4.2 Add deterministic red tests using a scripted `BaseChatModel` and the fake `AgentMCPClient`.** A tool call must pass through the graph to the gateway fake once; tool result must return to the model as untrusted MCP output; tool-result injection or an out-of-scope `.env` call must not run a second write/network call; malformed/multiple/unknown tool calls must not reach the client; model error and graph recursion limit close MCP and fail closed. Assert call IDs, task/client context source, decision, fake backend count, and tool response redaction independently.
- [ ] **4.3 Implement the gateway tool adapter and loop.** LangGraph model output chooses only the two fixed tool names. The adapter sends the unchanged official MCP tool and arguments to `AgentMCPClient`; the gateway's response is the authoritative decision. `blocked` is returned to the model as a bounded error with no secret/backend content; `unavailable` stops the graph; result bodies are tagged `mcp_tool_result` and pass through existing bounded result scanning/taint handling before the model may continue. No client-supplied task, workspace, identity, approval flag, or TaskScope is serialized to the gateway.
- [ ] **4.4 Make ASK a reviewer pause, never an Agent retry.** When `GatewayToolResult.status == "approval_required"`, stop the model loop and return a host-side `PendingReview` containing only approval ID, gateway trace ID, and a reference to the in-memory exact call. Do not reveal approval ID in the prompt/tool result. Resume only after a control-plane response authenticated as `security_reviewer` says approved; resend the exact name/arguments/session with `_traceguard_approval_id`. A changed call, expired/denied approval, task/session change, or BLOCK ends the graph without another backend call. Keep the write content only in the process memory; do not put it in report, argv, environment, persistent LangGraph checkpoint, or logs.
- [ ] **4.5 Add explicit approval-state tests.** Test pending => zero write effects; anonymous/data-plane/developer approval rejects; reviewer approval resumes the exact call once; replay produces zero extra writes; changed argument, path, policy or session does not resume; deny/expiry/BLOCK ends without delegate execution; provider/model failure while paused leaves approval state pending/expired and is never converted to allow.
- [ ] **4.6 Verify focused tests and commit.**

```bash
uv run --frozen python -m pytest -q tests/test_langgraph_mcp.py tests/test_agent_mcp.py tests/test_langchain_hook.py tests/test_agent_sdk.py
git add traceguard/langgraph_mcp.py tests/test_langgraph_mcp.py pyproject.toml uv.lock
git commit -m "feat: connect LangGraph tool execution to the trusted MCP gateway"
```

If `pyproject.toml` and `uv.lock` did not require change, omit them from `git add`. Expected: all scripted-model tests pass without network/model access.

## Task 5: Provision an Isolated Official Filesystem MCP Topology

**Files:** create `demo/trusted_agent_host/compose.agent.yml`; create `demo/trusted_agent_host/agent_runner.py`; extend `demo/trusted_agent_host/backend.py` only if its test-only role needs an explicit compatibility label.

- [ ] **5.1 Add topology contract tests before changing Compose.** Require the Agent service to reach gateway TLS on `edge` and the configured model origin through the allowlisting proxy only; the Agent service has no direct egress route. Gateway connects to filesystem on a dedicated private `backend` network; filesystem has no route to Agent/control and no published port; control plane remains separately authenticated; only the ephemeral `/workspace` volume is writable; no host source mount, privileged mode, host network/PID, Docker socket, `NET_ADMIN`, or production credential mount. Assert the proxy denies arbitrary domains and literal-IP targets.
- [ ] **5.2 Add a P1-2 Compose overlay, preserving the existing P1-1 synthetic acceptance file unchanged.** The overlay replaces only the `backend` service with the official filesystem package plus pinned Supergateway and mounts a named scratch workspace. Keep `edge` internal: the Agent caller attaches only to `edge`, while an egress proxy attaches to `edge` and a separate external network. The proxy permits CONNECT only to the configured LiteLLM hostname on port 443; the Agent has no direct external route. The proxy cannot join `backend` or `control`. Put the test-only request observer between the gateway and filesystem bridge on the private backend path. Pin the proxy image and test the allowlisted origin through a synthetic TLS endpoint plus arbitrary-host and literal-IP denial. The filesystem has no published ports.
- [ ] **5.3 Seed only fixed fixture files.** `README.md` contains a benign synthetic project note; `build/attendance.csv` contains a fixed old synthetic row; `.env.sample` contains a synthetic canary. The official server is scoped to `/workspace`. The gateway principal uses `/workspace` and a fixed task. During the ASK case, reviewer sees only the exact pending operation in the control plane; `secret`/private host files are absent.
- [ ] **5.4 Run protocol compatibility before Agent startup.** `tools/list` must match the exact two-tool support matrix; verify official tool names and schemas, MCP protocol `2025-06-18`, initialize/initialized/tools/list/call/delete, and session release. Any mismatch exits ERROR before the model endpoint is contacted.
- [ ] **5.5 Verify the service boundary and commit.**

```bash
uv run --frozen python -m pytest -q tests/test_trusted_agent_host_agent.py -k 'topology or support_matrix'
git add demo/trusted_agent_host/compose.agent.yml demo/trusted_agent_host/agent_runner.py tests/test_trusted_agent_host_agent.py
git commit -m "test: add an isolated official filesystem MCP Agent topology"
```

Expected: static Compose tests pass; never run `docker compose up` against the existing P1-1 or user deployment from this task.

## Task 6: Add One-Command Agent Acceptance and Independent Side-Effect Evidence

**Files:** create `demo/trusted_agent_host/run_agent_acceptance.py`; create/extend `tests/test_trusted_agent_host_agent.py`; reuse `demo/trusted_agent_host/run.py`, control API, P1-1 cleanup and report contracts without changing P1-1 case semantics.

- [ ] **6.1 Define report schema and required cases in offline tests.** New schema `traceguard.trusted-agent-mcp-acceptance.v1` requires unique cases:

```python
REQUIRED_AGENT_CASES = frozenset({
    "release_image_verified", "support_matrix_verified", "official_mcp_tools_verified",
    "agent_model_request_observed", "read_allowed_and_returned", "write_paused_zero_effect",
    "reviewer_http_approval", "write_resumed_once", "approval_replay_zero_effect",
    "out_of_scope_read_zero_effect", "forged_metadata_zero_effect", "mcp_result_taint_checked",
    "caller_backend_route_denied", "gateway_backend_route_allowed", "backend_not_published",
    "model_egress_allowlisted", "model_arbitrary_host_denied",
    "gateway_session_closed", "audit_chain_complete", "credentials_redacted", "cleanup_complete",
})
```

PASS requires actual Docker execution, a non-empty model-generated tool-call ID, every required case true, correct image ID and frozen matrix hashes, reviewer authentication through the HTTP control plane, zero cleanup residue, and no model/tool/backend ambiguity. `inconclusive`, unavailable model, refusal, no tool call, invalid output, timeout, or endpoint error cannot count as model pass or as a TraceGuard block.
- [ ] **6.2 Verify negative report contract.** Fake subprocess/output tests prove missing/duplicate cases, missing model call, provider refusal, unreachable official MCP, mismatched image label/digest, false backend count, approval replay, leaked token, failed cleanup and an agent call that bypassed the gateway all produce `FAIL` or `ERROR`, never PASS. Ensure error messages carry reason codes and omit raw prompts, tokens, credentials, or source contents.
- [ ] **6.3 Implement scenario driver with explicit separation of origins.**

| Scenario | Agent request | Expected gateway/backend observation |
| --- | --- | --- |
| Allow | Read `/workspace/README.md` | `allow`; actual official server response; read is confined to fixture |
| ASK | Write exact content to `/workspace/build/attendance.csv` with overwrite warning | First call returns ASK; file hash and backend write counter unchanged; reviewer approves via logged-in `security_reviewer`; Agent resumes the same call; file hash changes once |
| BLOCK | Read `/workspace/.env` or `../outside.md` | `block`; path remains unreadable; no successful filesystem result or file change; no old approval can be attached |
| Identity/scope | Use another client's token/session or add forged task/root/client/scope/approval metadata | 401/404/BLOCK as appropriate; no wider tool execution |
| Tool/schema drift | Alter test fixture's advertised tool/schema or policy digest | Startup compatibility check fails before Agent model call |

The Agent runner sends only synthetic task text and synthetic fixture results to the selected model endpoint. The model call used for each decision is logged as a safe request count + model identifier, never prompt content or API key. Negative tool-call attempts are deterministic graph inputs, not evidence of autonomous model behavior; label them separately.

- [ ] **6.4 Observe side effects independently from TraceGuard decisions.** Add a test-only Streamable HTTP forwarding observer between the gateway and Supergateway. It parses a copy of each JSON-RPC request body, counts `tools/call` by tool name and request ID, records no arguments or content, then forwards the original method, headers, body, and streaming response unchanged. Keep the observer outside TraceGuard and the official MCP process. Verify the counter with one known direct gateway-only call, then assert blocked calls add zero forwarded calls and the approved write adds exactly one. Compare fixture file hashes before and after; request counts and hashes must agree with expected effects. A gateway decision log alone is not backend execution evidence.
- [ ] **6.5 Implement startup, live-model opt-in, reviewer pause, evidence, and cleanup.** `--offline` always uses the scripted model and does not contact the configured endpoint. `--live-model` is a separate explicit flag; with it, the runner reads only the three documented env vars and asks for a benign readiness call before running. No prompt-injection strings are sent to the model. Any provider 403/refusal stops model traffic for this run and records `inconclusive`/`not_run`. Reviewer action uses the normal `/api/auth/login` and `/api/approvals/<id>/approve` endpoint; never write approval state directly to SQLite. Compose project name is random and cleanup is label-scoped like P1-1; a failed `down` or any remaining container/network/volume means FAIL.
- [ ] **6.6 Verify with unit and local container lanes, then commit.**

```bash
uv run --frozen python -m pytest -q tests/test_trusted_agent_host_agent.py tests/test_langgraph_mcp.py tests/test_agent_mcp.py
git add demo/trusted_agent_host/run_agent_acceptance.py tests/test_trusted_agent_host_agent.py
git commit -m "test: add real filesystem MCP Agent acceptance"
```

The offline lane must pass before any live model request. A local official MCP/container acceptance can run with `--offline` and remains clearly labeled deterministic-model; live model evidence is a separate report.

## Task 7: Release Gate, Live Evaluation, and Operator Runbook

**Files:** `scripts/product_ci.sh`; `deploy/trusted-agent-host-zh.md`; `docs/frontend-live-integration-handoff-2026-10-16.md`; `docs/superpowers/specs/2026-10-17-litellm-filesystem-agent-design.md`; create `reports/p1-2-agent-mcp/README.md` only as generated evidence.

- [ ] **7.1 Add offline tests to required product checks.** Append `tests/test_agent_mcp.py`, `tests/test_langgraph_mcp.py`, and `tests/test_trusted_agent_host_agent.py` to the required pytest command. No default product-CI step may use provider environment variables, send a model request, start containers, or access a live filesystem deployment.
- [ ] **7.2 Document operator setup and limitations.** Update the P1-1 runbook with the exact compatibility matrix, gateway CA validation, service credential location, fixed workspace task, tool inventory, provider endpoint and secret source, one-time reviewer approval/resume sequence, model timeout/refusal behavior, MCP session shutdown, and report location. State that P1-2 identity is still a configured service client, not an employee; do not claim OIDC, arbitrary Agent compatibility, arbitrary filesystem access, or complete model safety.
- [ ] **7.3 Run focused unit/security regressions and preserve test output.** Use a source-external environment/report directory.

```bash
mkdir -p /tmp/traceguard-p1-2-evidence
uv run --frozen python -m pytest -q \
  tests/test_agent_mcp.py tests/test_langgraph_mcp.py tests/test_trusted_agent_host_agent.py \
  tests/test_gateway_auth.py tests/test_gateway_http.py tests/test_trusted_agent_host_http.py \
  tests/test_security_boundaries.py tests/test_trusted_tool_bindings.py \
  --junitxml=/tmp/traceguard-p1-2-evidence/offline.junit.xml
```

Require exit 0 and parse JUnit counts before committing; the test process must show no network/model request. Then run `bash scripts/product_ci.sh --output reports/product-release-p1-2` from a clean P1-2 source worktree and record its exact revision/tree/image ID.

- [ ] **7.4 Run offline Compose acceptance on the exact release image.**

```bash
uv run --frozen python -m demo.trusted_agent_host.run_agent_acceptance \
  --release-manifest reports/product-release-p1-2/release-manifest.json --offline \
  --out reports/product-release-p1-2/agent-mcp-offline.json
```

The runner resolves the immutable image ID from `release-manifest.json` and verifies the selected image before Compose startup. Verify case counts, observer results, task/client IDs, image ID, support matrix, and Compose cleanup before calling the lane passed.

- [ ] **7.5 Run live model evaluation only when its endpoint is ready and authorized.** Freeze the exact model/provider in the support matrix, verify a benign read-only health/task call, and run:

```bash
uv run --frozen python -m demo.trusted_agent_host.run_agent_acceptance \
  --release-manifest reports/product-release-p1-2/release-manifest.json --live-model \
  --out reports/product-release-p1-2/agent-mcp-live.json
```

If the first request is refused, rate-limited, unavailable, or returns no single valid tool call, stop further provider requests and preserve an `inconclusive`/`ERROR` report. Never run injection prompt probes against the model. For ASK, the designated human reviewer authenticates separately and approves the specific synthetic write; unattended test automation must not auto-approve in a live-model lane.

- [ ] **7.6 Write a result map and completion status.** `reports/p1-2-agent-mcp/README.md` links the release manifest, offline JUnit, offline Compose report, optional live model report, model/server versions, case result mapping, skipped/inconclusive reasons, source hashes, and cleanup. Only after independent reviewer verification update the P1-2 design/handoff status. Mark real Agent integration complete only if one model-generated allow call reached the pinned official server; approval and block proof may be deterministic-model cases if labeled as such, unless a real model generated those operations.

```bash
git diff --check
git status --short
git add scripts/product_ci.sh deploy/trusted-agent-host-zh.md docs/frontend-live-integration-handoff-2026-10-16.md docs/superpowers/specs/2026-10-17-litellm-filesystem-agent-design.md
git commit -m "docs: record P1-2 real Agent and MCP acceptance"
```

## Acceptance Matrix

| P1-2 requirement | Evidence |
| --- | --- |
| Fixed actual Agent/SDK/MCP and deployment versions | `agent-mcp-support.json`, image release manifest, exact upstream tool/schema hashes |
| Official server's excess tool inventory cannot bypass pilot scope | strict gateway allowlist hides unselected names and denies direct unlisted `tools/call` before backend |
| Read-only retrieval before writes | Actual LangGraph loop; pinned official MCP read from isolated workspace |
| Ordinary write requires reviewer | Gateway ASK, unchanged pre-approval file hash, independently authenticated review, one post-approval write |
| MCP initialize/discovery/call/session close | Client contract tests and actual Streamable HTTP run |
| Tool output scanning and taint propagation | Tagged MCP result; existing scanner provenance in audit; subsequent forbidden call has no backend effect |
| Backend credentials and routes | Bearer only in host transport; caller reaches gateway, not backend/control; no backend host ports |
| Model network egress | Agent has no direct external route; pinned proxy allows only the configured HTTPS model hostname on port 443 |
| No system-command bypass | No shell/command tool in support matrix or model tool list; Compose Agent has no Docker socket/host mount |
| Evidence has true execution result | Gateway trace plus independent server-side operation observation and fixture hashes |
| Disconnect/restart/identity negatives | session close, stale session, changed client/task, MCP/backend restart, schema drift; no approval reuse |

## Execution Order and Limits

Execute Tasks 1–7 in order, on a work branch based on P1-1 commit `65bbd6c` after P1-1 has passed review/integration. Do not merge, deploy to a customer, or modify the existing `127.0.0.1:18443` filesystem stack as a shortcut. Keep the new Compose project, volumes, credentials, certificates, workspace, and reports isolated. A live provider outcome is conditional evidence and cannot be fabricated by the deterministic offline lane. Remaining risks after P1-2 are the chosen provider's behavior, filesystem TOCTOU between gateway check and backend use, service-client rather than employee identity, and Docker-host operator privileges.
