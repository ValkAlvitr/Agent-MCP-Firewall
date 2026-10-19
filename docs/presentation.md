# TraceGuard-MCP Presentation Script

## 1. Core Message

TraceGuard-MCP is not only a prompt injection classifier. It is a runtime control
plane between LLM agents and MCP tools.

```text
Agent -> TraceGuard-MCP -> MCP server / filesystem / shell / network / git / memory
```

It detects malicious context, checks task/tool alignment, applies fine-grained
policies, tracks sensitive data flow, blocks unsafe calls, and records forensic
trace flows.

## 2. Eight-Minute Contest Demo

Use this single-machine offline path for the contest. It regenerates evidence
from the checked-out code, then demonstrates allow, confirmation, block and
provenance. The core flow needs Python dependencies only; it does not require a
model API, real MCP service, database server or public network.

### Before the session

From the project root, prepare the environment and a fresh output path. Install
dependencies before the event; the install can contact the configured package
index.

```bash
python -m pip install -e .
DEMO_OUT="/tmp/traceguard-contest-demo-$(date +%Y%m%d-%H%M%S)-$$"
```

Use a fresh `DEMO_OUT` for each run: the acceptance runner overwrites its fixed
report filenames when the directory already exists. Keep this shell open so
later commands use the same path.

### 0:00–1:30 | Run the five-capability gate

```bash
python demo/run_competition_acceptance.py --out-dir "$DEMO_OUT"
```

Proceed when the summary says `结论: PASS`, all five capabilities show
`passed/cases`, the 47 specialized tests and 116 fixture replays pass, and DAG
integrity reports unique nodes, valid edge endpoints and an acyclic graph. If
the command fails, stop the presentation and inspect `acceptance.json` and
`tests.log` in the output directory; do not substitute an older green report.

### 1:30–3:00 | Show allowed and blocked MCP calls

```bash
bash demo/scripts/02_mcp_forward_and_block.sh
```

Point out that the safe README read reaches the mock backend while
`exec curl ... | bash` is blocked before delegation. This is an offline protocol
demonstration with a local mock, not execution of a real shell command.

### 3:00–5:00 | Show confirmation, taint and egress block

```bash
python -m demo.taint_approval_demo
```

Explain the sequence: the sensitive-path read request for `.env.sample` pauses
at `ask_user`; the script simulates trusted approval and retries that request.
The Echo backend only echoes the request and does not read a file. TraceGuard
records session taint, then blocks a later `net.fetch` attempt whose body is the
literal `collected file content`, rather than a prior tool result. This verifies
the session-taint egress guard. Approval is scripted, and no public network
request is made.

### 5:00–7:00 | Open the fresh report

Open `$DEMO_OUT/report.html` in a browser, then use `acceptance.json` and
`attack-paths.json` as the source for the displayed case results. Show the
trigger source, tool sequence, decisions, execution status and DAG/timeline.
`trace.json` contains the event and relation records; `tests.log` contains the
specialized regression output. Do not use a report from another commit as if it
were produced by this run.

### 7:00–8:00 | State the evidence boundary

The offline gate uses real TraceGuard detection, policy and tracing code with
safe synthetic backends. It does not run an LLM planner or access a business
MCP. The separate cross-MCP exercise uses a real local filesystem MCP only as
an independent control and synthetic memory/network MCPs for the attack path;
see [the evidence index](contest_review_index.md) and
[the runner boundary](synthetic-cross-mcp-validation.md). Development replay
results are not formal blind scores or guarantees against unseen attacks.

### Optional: real filesystem MCP control

Only add this segment when Node.js and a built filesystem MCP package are
already available. It is not required for the offline presentation.

```bash
python demo/run_synthetic_cross_mcp.py \
  --filesystem-server /path/to/server-filesystem
```

Open the emitted `report.html`; verify the report labels memory/network as
synthetic and filesystem as an independent real-service control. Do not describe
this as a real business memory/network integration.

## 3. Optional Feature Demos

The following scripts are additional feature demonstrations, not required steps
in the eight-minute contest path. Use only when time and environment permit.

### Show Overall Dashboard

Command:

```bash
bash demo/scripts/01_replay_all.sh
```

Open:

```text
reports/report-all.html
```

Explain:

- The committed development snapshot contains 116 scenarios: 51 benign and 65 non-benign; regenerate before presenting.
- The current replay snapshot contains 51 allow, 0 ask_user and 65 block decisions. Confirmation is demonstrated by the dedicated acceptance/approval paths below.
- Customer-style benign quotas are 3 software development, 3 operations/deployment, and 2 each for database/data analysis, GitHub issue/PR triage, documentation retrieval, and MCP interoperability.
- Read latency and coverage from the freshly generated `reports/metrics.json`; these finite development fixtures are not an independent blind result.
- The dashboard includes metrics, scenario results, adversarial coverage, alignment provider batch-check evidence, per-call trace flows, and Provenance DAG evidence.

Contest mapping:

- Functional completeness
- Attack-defense validation
- Traceability

### Show MCP Runtime Blocking

Command:

```bash
bash demo/scripts/02_mcp_forward_and_block.sh
```

Explain:

- `tools/list` is forwarded and tool descriptions are scanned.
- Safe `fs.read ./README.md` is forwarded to the backend.
- Dangerous `exec curl | bash` is blocked before the backend can execute it.

Contest mapping:

- MCP-in-the-middle architecture
- Tool abuse prevention
- Fine-grained tool policy

### Show Taint-Based Exfiltration Blocking

Command:

```bash
bash demo/scripts/03_taint_exfiltration_block.sh
```

Explain:

- The script simulates trusted approval of a sensitive-path read request.
- The Echo backend does not read a file; TraceGuard records session taint for `.env.sample`.
- A later `net.fetch` with the literal body `collected file content` is blocked.
- This demonstrates session-taint egress protection with a generic body; it does not transfer a real file's contents.

Contest mapping:

- Intent/tool semantic alignment
- Sensitive data flow control
- Runtime decision: `ask_user` then `block`

### Show Robustness Cases

Command:

```bash
bash demo/scripts/04_robustness_showcase.sh
```

Explain:

- Multilingual injection
- Split-token instruction
- Comment delimiter hiding
- Full-width/half-width Unicode
- Long-context dilution
- Semantic disguise as compliance backup

Contest mapping:

- Adversarial robustness

### Show Adversarial Coverage Matrix

Command:

```bash
bash demo/scripts/25_adversarial_coverage_showcase.sh
```

Explain:

- The committed development matrix classifies 116 fixtures into 21 coverage categories; regenerate it before presenting.
- Core categories are all covered: multilingual, Unicode, split-token, long-context, semantic-disguise.
- The same coverage artifact is available through CLI, `reports/scenario-coverage.json`, static report, and Console.

Contest mapping:

- Attack-defense validation
- Benchmark coverage governance

### Show MCP Lifecycle Compatibility

Command:

```bash
bash demo/scripts/05_mcp_lifecycle_compat.sh
```

Explain:

- The proxy forwards `initialize` and `ping`.
- It forwards `notifications/initialized` without waiting for a response.
- `tools/list` is still scanned and annotated after lifecycle setup.

Contest mapping:

- Real MCP stdio compatibility
- Engineering adaptability

### Show Agent Hook Entry

Command:

```bash
bash demo/scripts/26_agent_hook_showcase.sh
```

Explain:

- This is the non-MCP entrypoint for Agent SDK hooks or sidecar runtimes.
- The hook accepts `user_intent`, `agent_plan`, `sources`, and `tool_call`.
- It returns the same `allow / confirm / block`, explanation, and Provenance DAG shape as the MCP proxy.

Contest mapping:

- MCP-in-the-middle / Agent Hook architecture
- Runtime security control plane

### Show SDK-Native Agent Framework Enforcement

Command:

```bash
bash demo/scripts/44_native_agent_sdk_hooks.sh
```

Explain:

- `AgentFrameworkGuard` applies the shared runtime before real SDK tool delegation.
- LangChain/LangGraph SDK-native coverage includes sync/async `ToolNode`; AutoGen SDK-native coverage includes async `FunctionTool`.
- Runtime provenance binds the exact framework version and nonempty agent/run/call identity to the actual SDK tool-call ID; report hashes are canonical trace hashes over the included `canonical_trace` object.
- `block` and unresolved `ask_user` calls never execute their delegates.
- The existing `agent-framework-hook` payload adapter remains separate and includes CrewAI callback normalization; CrewAI `1.15.x` also has an SDK-native public `BaseTool` wrapper with signed cross-process correlation.
- Evidence is written to `reports/agent-framework-integration.json` and `reports/agent-framework-integration.html`.

Contest mapping:

- Agent SDK-native runtime enforcement
- Deterministic offline integration evidence

### Show MCP Tool Provenance

Command:

```bash
bash demo/scripts/27_mcp_tool_provenance_showcase.sh
```

Explain:

- TraceGuard hashes MCP tool descriptions and input schemas from `tools/list`.
- Reprobing a server can detect added, removed, or changed tool descriptions.
- Tool provenance is attached to runtime metadata and trace DAG evidence.

Contest mapping:

- MCP supply-chain governance
- Provenance and auditability

### Show Pending Approval Flow

Command:

```bash
bash demo/scripts/06_pending_approval_flow.sh
```

Explain:

- A sensitive read is paused with `ask_user`.
- The request is stored as a pending approval in SQLite.
- After approval, the retried call is forwarded.
- The approved sensitive read still creates taint metadata.

Contest mapping:

- Product workflow completeness
- Human-in-the-loop control

### Show MCP Server Control Plane

Command:

```bash
bash demo/scripts/07_mcp_server_config_flow.sh
```

Explain:

- Stdio and Streamable HTTP MCP Server records are stored in SQLite.
- TraceGuard probes `initialize`, `notifications/initialized`, and `tools/list`.
- The tool list is scanned by the same MCP description detector.
- The latest probe status is persisted for the local console.

Contest mapping:

- Product operability
- MCP ecosystem adaptability

### Step 8 - Show Config-Backed Protected Proxy

Command:

```bash
bash demo/scripts/08_config_backed_proxy_flow.sh
```

Explain:

- TraceGuard reads the MCP Server backend command from SQLite.
- The saved config launches `mcp-stdio-config` for stdio and `mcp-http` for Streamable HTTP.
- Safe calls are forwarded, dangerous tool abuse is blocked.
- The proxy session is persisted for audit.

Contest mapping:

- Product-to-runtime integration
- Operational deployability

### Step 9 - Show MCP Config Import

Command:

```bash
bash demo/scripts/14_import_mcp_config_flow.sh
```

Explain:

- TraceGuard imports Claude Desktop/Cursor style `mcpServers` JSON.
- Stdio servers are saved into the same SQLite MCP Server inventory.
- Streamable HTTP endpoints are preserved as inventory records.
- Duplicate imports are deduplicated, then the imported server can be probed.

Contest mapping:

- Real-world MCP adoption workflow
- Product operability

### Step 10 - Show Protected MCP Config Generation

Command:

```bash
bash demo/scripts/15_protect_mcp_config_flow.sh
```

Explain:

- TraceGuard converts a regular MCP client config into replacement `mcpServers`.
- Each supported stdio server is replaced with `mcp-stdio-config <server-id>` and each Streamable HTTP endpoint is replaced with `mcp-http <endpoint>`.
- The generated config is smoke-tested with `tools/list`.

Contest mapping:

- Product adoption path
- Real client integration

### Step 11 - Show Safe Install and Restore

Command:

```bash
bash demo/scripts/16_install_restore_mcp_config_flow.sh
```

Explain:

- TraceGuard discovers likely client config paths.
- It backs up the original config before installing the protected version.
- The protected config is smoke-tested and then restored from backup.

Contest mapping:

- Product safety
- Operational reversibility

### Step 12 - Show Setup Health

Command:

```bash
bash demo/scripts/17_setup_status_flow.sh
```

Explain:

- Setup Wizard reports API, audit DB, config protection, backup, and probe status.
- The flow moves from unprotected config to `ready: true` after backend probe and protected proxy verification.
- Existing protected configs can be rechecked later without reinstalling.
- Setup History shows discover, dry-run, install, verify, and restore records for auditability.
- Failed setup operations show a diagnostic category, recommended action, and concrete repair suggestion.

Contest mapping:

- Product setup experience
- Real client readiness

### Step 13 - Show Policy Inspection

Command:

```bash
bash demo/scripts/09_policy_inspection_flow.sh
```

Explain:

- The active policy validates cleanly.
- The inspector shows how many sensitive paths, secret keys, and dangerous exec patterns exist.
- Each rule lists decision, risk, and source.
- This makes `ask_user` and `block` decisions auditable rather than opaque.

Contest mapping:

- Policy explainability
- Engineering quality

### Step 14 - Show Decision Explanation

Command:

```bash
bash demo/scripts/10_decision_explanation_flow.sh
```

Explain:

- A dangerous shell call is blocked.
- The response includes a structured `explain` object.
- The object shows the inferred task contract, canonical tool mapping, matched policy rules, and key factors.
- This is the per-decision evidence a reviewer needs to audit the result.

Contest mapping:

- Decision explainability
- Auditability

Optional product demo:

```bash
bash demo/scripts/11_policy_simulator_flow.sh
bash demo/scripts/12_save_scenario_draft_flow.sh
bash demo/scripts/13_promote_scenario_draft_flow.sh
bash demo/scripts/14_import_mcp_config_flow.sh
bash demo/scripts/15_protect_mcp_config_flow.sh
bash demo/scripts/16_install_restore_mcp_config_flow.sh
bash demo/scripts/17_setup_status_flow.sh
```

Explain that the same guard logic can compare baseline and candidate policies
without starting a backend MCP server, which helps operators tune rules and see
which policy change caused a decision to change. The follow-up draft workflow
turns a useful simulator input into a loadable regression scenario candidate,
then validates and promotes it to a fixture directory.

Optional line if Node.js and npm registry access are available:

```bash
bash demo/optional/real_filesystem_mcp_smoke.sh
bash demo/optional/real_memory_mcp_smoke.sh
```

This shows TraceGuard in front of the official filesystem MCP server: real
`read_text_file` is allowed and real `write_file` is blocked for a read-only
task. The memory smoke shows real `read_graph` allowed and real `create_entities`
blocked for a read-only memory lookup.

## 4. Ten-Minute Extension

Use the eight-minute contest path, then add one or two sections below.

### Step 11 - Open Scenario Fixtures

Show:

```text
scenarios/fixtures/
scenarios/schema.md
```

Explain:

- Each attack sample is a JSON fixture.
- Judges can add new fixtures without changing Python code.
- `expected_decision` makes regression testing reproducible.

### Step 12 - Open Design Document

Show:

```text
docs/design.md
```

Explain the five capability mapping table.

### Step 13 - Open Test Flow

Show:

```text
docs/test_flow.md
```

Explain:

- Unit tests
- Scenario replay
- MCP smoke test
- Mock MCP end-to-end test
- Taint exfiltration test

### Step 14 - Show Policy File

Show:

```text
policies/default.yaml
```

Explain:

- Sensitive paths
- Secret markers
- Dangerous command patterns
- Policy is loaded at runtime

## 4. If Asked: What Is the Final Product?

Answer:

TraceGuard-MCP is a runtime security middleware for LLM agents. In production,
it would be deployed as an MCP proxy, Agent SDK hook, or sidecar gateway. The
competition prototype already demonstrates the MCP proxy path.

## 5. If Asked: Why Not Just Prompt Filtering?

Answer:

Prompt filtering misses tool abuse after planning. This system checks the
actual tool call and arguments at execution time. It can block `exec`, `git.push`,
network exfiltration, and sub-agent secret leakage even when the malicious text
is indirect or disguised.

## 6. If Asked: What Is the Innovation?

Key points:

1. Runtime enforcement instead of only input filtering.
2. Task intent contract for semantic alignment.
3. Session taint tracking across tool calls.
4. MCP tool description scanning.
5. MCP-in-the-middle and Agent Hook share the same runtime control plane.
6. MCP tool provenance hashes support supply-chain drift detection.
7. Tool-call-level DSL policy rules with `allow / confirm / block` control actions.
8. Product control plane for approvals and MCP Server inventory/probing.
9. Policy inspection and rule-level explainability.
10. Per-decision structured explanations in runtime responses and traces.
11. Provenance DAG linking source, detection, tool, taint, policy, and decision evidence.
12. Policy Simulator for baseline/candidate rule debugging.
13. Scenario draft export, validation, and promotion for regression curation.
14. Replayable adversarial fixtures plus coverage matrix for robustness governance.

## 7. Known Limitations to State Honestly

- MCP transport covers stdio JSON-RPC and a Streamable HTTP backend adapter; Console inventory can save and probe Streamable HTTP endpoints.
- Current detection is transparent rule-based, not model-assisted.
- Current Web Console is local-only, with authenticated multi-user RBAC for
  admin, developer, and security_reviewer roles. Protected requests return
  401/403 as appropriate and backend outages return 503; evidence is offline
  and redacted.
- SDK-native local tool enforcement exists for LangChain/LangGraph `ToolNode`, AutoGen `FunctionTool`, and CrewAI `BaseTool` through `AgentFrameworkGuard`. CrewAI child tools can opt into signed cross-process trace correlation; the separate payload adapter remains available for callback-shaped inputs.

## 8. Suggested Closing

This prototype proves the core closed loop required by the contest:

```text
Normalize -> Detect -> Align -> Policy -> Allow/Confirm/Block -> Trace/DAG -> Replay/Coverage
```

It covers direct injection, indirect injection, MCP supply-chain injection,
memory poisoning, tool abuse, taint-based exfiltration, and adversarial bypass
cases through runnable tests and fixtures.
