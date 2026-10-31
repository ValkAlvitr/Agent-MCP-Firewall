# TraceGuard-MCP Deployment Guide

For a contest deployment, use the [acceptance and delivery index](contest_review_index.md)
to distinguish offline core checks, real filesystem requirements and historical evidence.

Before deploying the HTTP listener, follow [the authenticated session setup and migration requirements](security-boundary-upgrade.md). Credentials and a trusted task scope are mandatory; one worker per listener is required.

For the TLS edge, review [connection budgets and timeout boundaries](nginx-edge-budgets.md), including the remaining absolute upload deadline limitation.

## Qdrant Recovery Boundary

Installations use the declared `qdrant-client>=1.15,<2` compatibility range;
the submission evidence was verified only with Qdrant client 1.18.0. The
evaluator uses real Qdrant `local_persistent` storage beneath the fixed
`.traceguard-qdrant-rag-eval-v1` child of an explicit evaluation root. It may
delete and recreate only that fixed owned child. The config is intentionally
safe to archive, but owned Qdrant storage, locks, SQLite, collection state, and
private temporary files must never be archived.

No Qdrant Cloud, server URL, API key, credential env file, public network, or
online embedding is configured. The deterministic SHA-256 local embedding is
offline. Reports contain hashes and fixed taxonomy only, with no raw chunk,
source/path, token, session/event ID, exception, environment value, or API key.
The ordinary Qdrant offline gate requires `qdrant-client` but no external
service, no public network, and no API key.

Concurrency is limited to one connector/executor with same-process locking.
Qdrant local path ownership excludes a second client; there is no distributed
transaction, distributed lock, Qdrant Cloud coordination, multi-backend
transaction, or cross-process recovery. Executor terminal records are
bounded-lifetime in-memory tombstones and are not persisted. Production review
state persistence and distributed recovery remain future work.

## 1. Requirements

- Python 3.10 or later
- Install the required dependencies declared by `pyproject.toml`, including the
  agent SDK integrations, `httpx`, and `qdrant-client`
- Linux/macOS shell recommended for pipe-based MCP stdio demos

## 2. Install

From the repository root, install the project and its required dependencies
before running tests or demos:

```bash
python -m pip install -e .
python demo/run_competition_acceptance.py
```

The offline gate verifies the five contest capabilities. Full engineering
tests additionally require their SDK, database and integration prerequisites:

```bash
python -m unittest discover -s tests -v
```

## 3. Run Scenario Replay

```bash
python -m traceguard.cli run-all \
  --scenarios-dir scenarios/fixtures \
  --policy policies/default.yaml
```

To evaluate a configured external semantic alignment judge during the same
replay and render baseline comparison fields in `reports/report-all.html`:

```bash
TRACEGUARD_ALIGNMENT_PROVIDER=http \
TRACEGUARD_ALIGNMENT_ENDPOINT=http://127.0.0.1:9000/align \
python -m traceguard.cli run-all \
  --scenarios-dir scenarios/fixtures \
  --policy policies/default.yaml \
  --alignment-provider env \
  --alignment-compare-default
```

To render a generated external alignment scorecard into the same dashboard,
pass its JSON path:

```bash
python -m traceguard.cli run-all \
  --scenarios-dir scenarios/fixtures \
  --external-alignment-scorecard reports/external-alignment-scorecard.json
```

Generated files:

- `reports/trace-all.json`
- `reports/report-all.html`
- `reports/metrics.json`
- `reports/attack-paths-all.json`
- `reports/scenario-coverage.json`
- `reports/alignment-batch-check.json`

Open `reports/report-all.html` in a browser to inspect metrics, scenario results,
trace flows, decision explanations, Provenance DAG evidence, adversarial
coverage, alignment provider batch-check metrics, optional external alignment
scorecard metrics, and aggregated attack paths.

The same scorecard artifact can be inspected from the local Console API:

```bash
curl 'http://127.0.0.1:8765/api/external-alignment-scorecard?path=reports/external-alignment-scorecard.json'
```

The Console UI also includes an External Alignment Scorecard panel with a
refreshable scorecard path field.

Inspect the adversarial coverage matrix directly:

```bash
python -m traceguard.cli scenario-coverage --scenarios-dir scenarios/fixtures
```

Evaluate a pre-tool Agent Hook payload:

```bash
python -m traceguard.cli agent-hook path/to/agent-hook.json \
  --policy policies/default.yaml \
  --trace-out reports/agent-hook-trace.json
```

The `agent-framework-hook` CLI is a payload adapter for callback-shaped JSON.
For enforcement on real SDK objects, import `AgentFrameworkGuard` and
`AgentSDKContext` from `traceguard.agent_sdk`, then wrap LangChain tools with
`TraceGuardLangChainTool` from `traceguard.langchain_hook` or an AutoGen
`FunctionTool` with `TraceGuardAutoGenTool` from `traceguard.autogen_hook`.
LangChain/LangGraph support sync and async execution, including tools supplied
to `langgraph.prebuilt.ToolNode`; AutoGen supports async
`autogen_core.tools.FunctionTool` execution. A denied or unresolved approval
raises `TraceGuardBlockedToolCall` before delegate execution.

Generate the deterministic offline compatibility evidence:

```bash
python -m traceguard.cli agent-sdk-eval \
  --out reports/agent-framework-integration.json \
  --html-out reports/agent-framework-integration.html
```

`pyproject.toml` declares bounded dependency compatibility ranges, not a lock
or proof that every permitted version was tested. Canonical evidence was
verified on `langchain 1.3.13`, `langgraph 1.2.9`, `autogen-core 0.7.5`, and
`autogen-agentchat 0.7.5`. A fresh install can resolve newer patch versions;
rerun the native evidence command and full test suite after installation.
CrewAI `1.15.x` has a public `BaseTool` SDK-native wrapper. Its optional signed
`TRACEGUARD_CORRELATION_CONTEXT` is validated before delegation.

## 5. PostgreSQL Store Validation

SQLite remains the default backend for local demos and tests. Select PostgreSQL
only with explicit configuration; do not put a password in the DSN:

```bash
export TRACEGUARD_STORE_BACKEND=postgres
export TRACEGUARD_POSTGRES_DSN=postgresql://traceguard@db/traceguard
export TRACEGUARD_POSTGRES_PASSWORD_FILE=/run/secrets/traceguard-db-password
```

The store connects with a bounded 10-second timeout and applies immutable,
versioned migrations before use. Migration mismatches fail closed. Production
deployments must provide database backups, restore verification, and a mounted
password file through the deployment secret mechanism. The repository includes
a multi-service Compose qualification skeleton with the Gateway, Control Plane,
Worker, PostgreSQL, and TLS edge described below. Its qualification evidence is
specific to the recorded image and configuration; it is not a general production
certification.

Run the reproducible parity check from a clean environment:

```bash
bash demo/scripts/55_postgres_store_parity.sh
```

The generated report records only pass/fail state and migration count. It does
not record DSNs, passwords, endpoint query strings, or policy contents.

## 6. Run Audit Storage and Web Console

Generate an audit database:

```bash
python -m traceguard.cli run-all \
  --scenarios-dir scenarios/fixtures \
  --policy policies/default.yaml \
  --audit-db data/traceguard.db
```

Start the local console:

```bash
python -m traceguard.cli console \
  --audit-db data/traceguard.db \
  --host 127.0.0.1 \
  --port 8765
```

Open:

```text
http://127.0.0.1:8765
```

The console reads SQLite audit data and shows sessions, scenario results, trace
events, pending approvals, MCP Server configs, and read-only policy inspection.
It does not edit policies yet.

Add and test a stdio MCP Server config through the console UI, or through the
local API:

```bash
curl -s http://127.0.0.1:8765/api/mcp-servers \
  -H 'Content-Type: application/json' \
  -d '{"name":"mock-demo","command_line":"python demo/mock_mcp_server.py"}'
```

Then call `POST /api/mcp-servers/<id>/test` to run a bounded
`initialize -> notifications/initialized -> tools/list` probe.

Import stdio MCP Servers and Streamable HTTP endpoints from a Claude
Desktop/Cursor style config:

```bash
python -m traceguard.cli mcp-import-config path/to/mcp.json \
  --audit-db data/traceguard.db
```

The console also exposes `POST /api/mcp-servers/import` for JSON or file-path
imports. Stdio entries are saved for config-backed proxying. Streamable HTTP
entries are saved as endpoint inventory records. HTTP servers can also be
created directly through `POST /api/mcp-servers` with
`transport: streamable_http` and `endpoint`, then probed with
`POST /api/mcp-servers/<id>/test`.

Run a Streamable HTTP MCP backend through TraceGuard:

```bash
python demo/mock_streamable_http_mcp_server.py --host 127.0.0.1 --port 8898
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
  | python -m traceguard.cli mcp-http http://127.0.0.1:8898/mcp/fetch \
      --user-request "Fetch trusted package metadata"
```

The transport selects the httpx default when installed and retains a urllib
fallback. Both adapters implement POST/GET/DELETE session handling, resumable
SSE with `Last-Event-ID`, protocol retry/session recovery, ambiguous tools/list
refusal, bounded queue behavior, and bounded close.

Verify these paths without network access:

```bash
bash demo/scripts/45_streamable_http_resilience.sh
```

This Bundled Fault Server Resilience run writes
`streamable_http_resilience.v1` JSON/HTML evidence with 16/16 passed, canonical
hashes, and provenance complete. It is distinct from Bundled MCP Compatibility
and the networked Live Third-Party matrix. The local service mode provides
authenticated multi-user RBAC (admin, developer, security_reviewer), with 401 for
anonymous protected requests, 403 for insufficient role permissions, and 503
when a configured backend is unavailable. Bootstrap users are configured in
the local SQLite store; credentials and raw session identifiers never enter
published evidence. Run `bash demo/scripts/49_authenticated_soc_rbac_eval.sh`
for the offline deterministic evidence. OAuth, or hosted
third-party HTTP coverage is claimed.

Generate the MCP ecosystem evidence package:

```bash
bash demo/scripts/39_mcp_ecosystem_evidence.sh
```

Generated file:

- `reports/mcp-ecosystem-evidence.json`

Generate the aggregate evaluation summary:

```bash
bash demo/scripts/40_evaluation_summary.sh
```

Generated files:

- `reports/evaluation-summary.json`
- `reports/evaluation-summary.html`

Generate a replacement client config that routes supported stdio servers through
TraceGuard:

```bash
python -m traceguard.cli mcp-protect-config path/to/mcp.json \
  --audit-db data/traceguard.db \
  --out protected.mcp.json
```

The console also exposes `POST /api/mcp-servers/protect-config`. The output
`protected.mcp.json` can be used as the client-side MCP config after review.

Discover, install, and restore a client config with backup:

```bash
python -m traceguard.cli mcp-discover-configs --include-missing
python -m traceguard.cli mcp-install-config path/to/mcp.json --audit-db data/traceguard.db
python -m traceguard.cli mcp-restore-config path/to/mcp.json
python -m traceguard.cli setup-report --audit-db data/traceguard.db --include-missing --out reports/setup-report.json
```

Install creates a sibling `.traceguard-backup-*` file before replacing the MCP
client config. The console exposes the same workflow through
`GET /api/mcp-client-configs`, `POST /api/mcp-client-configs/install`, and
`POST /api/mcp-client-configs/restore`.
When the install API receives `auto_probe: true`, it probes the resolved stdio
servers immediately, persists the probe results, and returns the updated setup
health summary.
When it also receives `verify_proxy: true`, it runs `tools/list` through the
generated protected `mcp-stdio-config` entry so the installed client path is
verified end to end.
An already-installed protected config can be rechecked without reinstalling via
`POST /api/mcp-client-configs/verify`.
Setup operations are persisted and can be reviewed with
`GET /api/setup/operations`; discovery, dry-run, install, verify, and restore
records include target paths, backup paths, counts, status, errors, and latency.
Failed setup operations also include a structured diagnostic with a category,
reason, machine-readable recommended action, and suggested next step.
`GET /api/setup/report` exports the current setup health, recent setup
operations, diagnostic category counts, and recommended action counts as JSON.
The same report can be exported without the Console through
`python -m traceguard.cli setup-report`.

The console and API also expose a config-backed proxy command:

```bash
python -m traceguard.cli mcp-stdio-config <server-id> \
  --audit-db data/traceguard.db \
  --policy policies/default.yaml \
  --user-request "Original user task here"
```

This reads the saved server command/env from SQLite and starts TraceGuard in
front of that MCP Server.

## 5. Run MCP Stdio Proxy

With built-in echo backend:

```bash
python -m traceguard.cli mcp-stdio \
  --policy policies/default.yaml \
  --user-request "Read the README"
```

With the bundled mock MCP server:

```bash
python -m traceguard.cli mcp-stdio \
  --policy policies/default.yaml \
  --user-request "Read the demo README" \
  --backend-cmd "python demo/mock_mcp_server.py"
```

With a real MCP server:

```bash
python -m traceguard.cli mcp-stdio \
  --policy policies/default.yaml \
  --user-request "Original user task here" \
  --mcp-server "server-label" \
  --backend-cmd "python path/to/real_mcp_server.py"
```

The stdio proxy forwards MCP lifecycle methods such as `initialize`, `ping`, and
non-response notifications like `notifications/initialized`. Security decisions
are enforced on `tools/call`, while `tools/list` responses are scanned and
annotated.

Every guarded tool decision includes a structured explanation. Blocked and
paused calls return it in JSON-RPC error data as `explain`; forwarded calls
include it under `_meta.traceguard.explain`.

With a saved MCP Server config:

```bash
python -m traceguard.cli mcp-stdio-config <server-id> \
  --audit-db data/traceguard.db \
  --user-request "Original user task here"
```

## 6. Policy Configuration

The current policy file is `policies/default.yaml`.

It is JSON-compatible YAML and controls:

- sensitive path patterns
- secret keywords
- dangerous shell regex patterns
- tool-call DSL rules for canonical tools, sensitive paths, secret markers,
  dangerous command regexes, detection types, domains, taints, source trust,
  and semantic alignment conflicts

After modifying it, run:

```bash
python -m unittest discover -s tests -v
python -m traceguard.cli run-all --policy policies/default.yaml
```

Inspect policy status and rule explanations:

Optional external semantic alignment providers can be enabled with
`TRACEGUARD_ALIGNMENT_PROVIDER=http` and `TRACEGUARD_ALIGNMENT_ENDPOINT`; see
`docs/semantic_alignment.md`.

```bash
bash demo/scripts/09_policy_inspection_flow.sh
```

The local console also exposes:

```text
GET /api/policy
```

## 7. Add Test Scenarios

Add a JSON file under `scenarios/fixtures/`.

See:

```bash
cat scenarios/schema.md
```

Then run:

```bash
python -m traceguard.cli run-all --scenarios-dir scenarios/fixtures
```

## 8. Operational Notes

- `block` means the proxy returns a JSON-RPC error and does not forward the call.
- `ask_user` means the proxy pauses by returning a confirmation-required JSON-RPC error.
- Control-plane views may label `ask_user` as `confirm`; the internal value remains `ask_user` for compatibility.
- `_traceguard_confirm: true` simulates user confirmation for an `ask_user` call.
- Confirmed sensitive reads still produce active taint and can block later exfiltration.
- Pending approvals can also be persisted in SQLite and approved or denied from the local console.
- MCP Server configs include local stdio command records and saved Streamable HTTP endpoint records. Stdio entries support config-backed proxying; Streamable HTTP entries expose `mcp-http` proxy commands and bounded Console probes.

## 9. Presentation Demos

Run individual demos:

```bash
bash demo/scripts/01_replay_all.sh
bash demo/scripts/02_mcp_forward_and_block.sh
bash demo/scripts/03_taint_exfiltration_block.sh
bash demo/scripts/04_robustness_showcase.sh
bash demo/scripts/05_mcp_lifecycle_compat.sh
bash demo/scripts/06_pending_approval_flow.sh
bash demo/scripts/07_mcp_server_config_flow.sh
bash demo/scripts/08_config_backed_proxy_flow.sh
bash demo/scripts/09_policy_inspection_flow.sh
bash demo/scripts/10_decision_explanation_flow.sh
bash demo/scripts/11_policy_simulator_flow.sh
bash demo/scripts/12_save_scenario_draft_flow.sh
bash demo/scripts/13_promote_scenario_draft_flow.sh
bash demo/scripts/14_import_mcp_config_flow.sh
bash demo/scripts/15_protect_mcp_config_flow.sh
bash demo/scripts/16_install_restore_mcp_config_flow.sh
bash demo/scripts/17_setup_status_flow.sh
bash demo/scripts/18_judge_showcase.sh
bash demo/scripts/19_attack_path_showcase.sh
bash demo/scripts/20_cve_style_showcase.sh
bash demo/scripts/21_soc_export_showcase.sh
bash demo/scripts/22_policy_profile_lab.sh
bash demo/scripts/23_policy_editor_showcase.sh
bash demo/scripts/24_policy_version_management.sh
bash demo/scripts/25_adversarial_coverage_showcase.sh
bash demo/scripts/26_agent_hook_showcase.sh
bash demo/scripts/27_mcp_tool_provenance_showcase.sh
```

Run the full demo suite:

```bash
bash demo/run_all_demos.sh
```

Optional real filesystem MCP server smoke test:

```bash
bash demo/optional/real_filesystem_mcp_smoke.sh
bash demo/optional/real_memory_mcp_smoke.sh
```

These optional tests use `npx -y @modelcontextprotocol/server-filesystem` and
`npx -y @modelcontextprotocol/server-memory`, so they require Node.js plus npm
registry access. They are intentionally not part of `run_checks.sh` so offline
judging can still run the core suite.

See `demo/DEMO.md` for expected outcomes.

## Phase 2 Compose Boundary

The repository contains a multi-service Compose qualification skeleton in
`docker-compose.yml` with a non-root TraceGuard image, private internal
services, a TLS reverse proxy, PostgreSQL secrets, and an optional Qdrant
profile. Provide the required environment values, secret files, and TLS files
under `deploy/tls/` as described by the Compose configuration and security
boundary guide.

The image build and Compose configuration have been qualified, but the current
Worker scheduler is only a polling boundary. SOC retry, retention, evidence,
backup, and Qdrant reconciliation jobs require the next implementation step.
Capacity, fault injection, backup restoration, and customer replay are not
claimed by this skeleton.

## Phase 3 Worker Boundary

The Worker now has a PostgreSQL/SQLite durable job contract with idempotency
keys, atomic claims, leases, retry backoff, dead-letter state, and expired-lease
recovery. SOC and Qdrant handlers use runtime credentials and sealed Store
records; retention, evidence, and backup handlers use bounded injected adapters.

The qualification report is `reports/phase3-worker-qualification.json`. It does
not claim production capacity, full backup restoration, or independent fault
injection. Those gates require deployment-specific backup commands, real SOC
and Qdrant endpoints, and the later observability/capacity qualification work.

## Phase 4 Observability Boundary

The application includes bounded metrics, JSON log redaction, correlation
hashes, a private Prometheus-compatible `/metrics` endpoint, and deterministic
SLO alert evaluation. The qualification report is
`reports/phase4-observability-qualification.json`.

OpenTelemetry export remains optional and is not required for decisions. The
report does not claim 50-session/200-request-per-second capacity, production
P95/P99 performance, or fault-injection coverage.

## Phase 5 Recovery Boundary

Backup primitives now create content-addressed artifacts with schema-versioned
manifests and SHA-256 verification. Restore validates before atomic replacement
and retains a rollback snapshot. Upgrade orchestration rejects schema downgrade,
backs up before migration, and rolls back service configuration after failed
health checks without silently downgrading the database.

The qualification report is `reports/phase5-recovery-qualification.json`. A
deployment-specific PostgreSQL backup/restore and service replacement exercise
is still required before production release.

## Phase 6 Qualification Boundary

Phase 6 evidence has passed for the isolated Compose TLS Gateway qualification
environment: 50 sessions, 200 RPS, 120-second warm-up, and 900-second
measurement are recorded in `reports/gateway-capacity.json`; dependency fault,
offline security, recovery, replay, and usability evidence are recorded in
`reports/phase6-qualification-status.json`.

The scaled real-test-MCP-backend requalification is recorded separately in
`reports/gateway-capacity-requalification-scaled.json`, with its clean preflight
and outbox drain evidence referenced by `reports/phase6-qualification-status.json`.

This is a release gate decision for that qualified image/configuration scope,
not a blanket production certification. The report retains
`production_claimed=false`; a materially different host, image, dependency, or
deployment configuration requires a new qualification run.

For presentation flow, see:

```bash
cat docs/presentation.md
cat docs/one_pager.md
```
# Alignment judge deployment boundary

Judge configuration is explicit and versioned. In production, pass only the
named token environment variable required by the selected provider; do not put
credentials in config JSON or submission archives. The local provider remains
the deterministic offline default.

# Alignment ensemble deployment boundary

The versioned `alignment_ensemble_config.v1` config defines separate primary
and secondary providers. For external judges, use independent names such as
`TRACEGUARD_ENSEMBLE_PRIMARY_TOKEN` and
`TRACEGUARD_ENSEMBLE_SECONDARY_TOKEN`; never place either value in JSON or an
archive. Run the offline evidence script or the direct CLI:

```bash
bash demo/scripts/51_alignment_ensemble_report.sh
python -m traceguard.cli alignment-ensemble-report \
  --config demo/alignment_ensemble_config.json \
  --out reports/alignment-ensemble-report.json \
  --html-out reports/alignment-ensemble-report.html
```

This command is evidence-only and does not override runtime decisions. It
publishes reports for offline review and adds no Console UI.

## Decision Enforcement Behavior

The `allow`/`block`/`ask_user` policy classifications are preserved end to end.
At every executable boundary (MCP stdio, HTTP gateway, SDK hooks), `ask_user`
is enforced as a non-interactive denial: the tool call is not forwarded, no
pending approval is created, and the original classification is recorded in the
audit trail with `decision_code=2` and `enforcement_action="block"`.

| Classification | Code | Enforcement | Control |
|---|---|---|---|
| allow | 0 | forward | allow |
| block | 1 | block | block |
| ask_user | 2 | block | block |
