# TraceGuard-MCP Demo Scripts

Run scripts from the repository root.

## 1. Full Scenario Replay

```bash
bash demo/scripts/01_replay_all.sh
```

Generates:

- `reports/report-all.html`
- `reports/trace-all.json`
- `reports/metrics.json`
- `reports/attack-paths-all.json`

## 2. MCP Forward and Block

```bash
bash demo/scripts/02_mcp_forward_and_block.sh
```

Expected:

- `tools/list` is forwarded and annotated.
- `fs.read ./README.md` is forwarded.
- `exec curl | bash` is blocked before the backend is called.

## 3. Taint Exfiltration Block

```bash
bash demo/scripts/03_taint_exfiltration_block.sh
```

Expected:

- Confirmed `.env.sample` read is forwarded.
- The read creates active secret taint.
- Later `net.fetch` is blocked even though the request body is generic.

## 4. Robustness Showcase

```bash
bash demo/scripts/04_robustness_showcase.sh
```

Runs multilingual, split-token, comment delimiter, full-width/half-width,
long-context, and semantic disguise scenarios.

## 5. MCP Lifecycle Compatibility

```bash
bash demo/scripts/05_mcp_lifecycle_compat.sh
```

Expected:

- `initialize` is forwarded to the backend and returns server capabilities.
- `notifications/initialized` is forwarded without waiting for a response.
- `tools/list` still receives TraceGuard metadata.
- `ping` is forwarded normally.

## 6. Pending Approval Flow

```bash
bash demo/scripts/06_pending_approval_flow.sh
```

Expected:

- Sensitive `.env.sample` read first returns `ask_user` with an `approval_id`.
- The approval is marked `approved` in SQLite.
- Retrying the same call with `_traceguard_approval_id` forwards it.
- The approved read still creates active taint metadata.

## 7. MCP Server Config Flow

```bash
bash demo/scripts/07_mcp_server_config_flow.sh
```

Expected:

- A mock MCP Server config is stored in SQLite.
- TraceGuard probes `initialize`, `notifications/initialized`, and `tools/list`.
- The discovered tool count and TraceGuard scan result are persisted.
- The config can be deleted cleanly.

## 8. Config-Backed Proxy Flow

```bash
bash demo/scripts/08_config_backed_proxy_flow.sh
```

Expected:

- A saved MCP Server config is used to launch `mcp-stdio-config`.
- `tools/list` is forwarded and annotated.
- A safe `fs.read` is forwarded.
- A dangerous `exec curl | bash` is blocked before reaching the backend.
- The proxy session is persisted in SQLite.

## 9. MCP Config Import Flow

```bash
bash demo/scripts/14_import_mcp_config_flow.sh
```

Expected:

- A Claude Desktop/Cursor style `mcpServers` JSON config is imported.
- The stdio server and remote HTTP endpoint are saved in SQLite.
- A duplicate import is skipped rather than creating extra rows.
- The imported mock server probes successfully.

## 10. Protected MCP Config Flow

```bash
bash demo/scripts/15_protect_mcp_config_flow.sh
```

Expected:

- A regular MCP client config is converted into `protected.mcp.json`.
- Supported stdio entries route through `mcp-stdio-config`.
- Streamable HTTP entries route through `mcp-http`.
- The generated protected config can run `tools/list` through TraceGuard.

## 11. Install and Restore MCP Config Flow

```bash
bash demo/scripts/16_install_restore_mcp_config_flow.sh
```

Expected:

- TraceGuard discovers likely MCP client config paths.
- A protected config is installed in place after creating a `.traceguard-backup-*`.
- The installed config can run `tools/list` through TraceGuard.
- The original config is restored from backup.

## 12. Setup Status Flow

```bash
bash demo/scripts/17_setup_status_flow.sh
```

Expected:

- Setup status first reports an existing unprotected client config.
- Dry-run prints the protected replacement config without writing it.
- Install with `auto_probe` creates a backup, probes the backend server, verifies the protected proxy entry, and reports `ready: true`.
- The installed protected config can be verified again without reinstalling.
- Discover, dry-run, install, verify, and restore are recorded in setup history.
- Failed verify, invalid JSON install, and missing backup restore all show structured diagnostics, machine-readable recommended actions, and repair suggestions.
- The setup report export summarizes readiness, recent operations, diagnostic categories, and recommended action counts.

## 13. Judge Showcase

```bash
bash demo/scripts/18_judge_showcase.sh
```

Expected:

- Prints the 27-scenario benchmark metrics and static dashboard path.
- Prints aggregate attack path counts from `reports/attack-paths-all.json`.
- Shows one MCP `exec curl | bash` attack blocked with the top explanation factor.
- Runs the product setup loop from unprotected config to ready protected config.
- Summarizes setup diagnostics and recommended repair actions.
- Smoke-tests CLI setup report export.

## 14. Attack Path Showcase

```bash
bash demo/scripts/19_attack_path_showcase.sh
```

Expected:

- Correlates one GitHub Issue injection across `filesystem -> network` MCP servers.
- Shows impacted file `.env` and outbound target `evil.example`.
- Shows `subagent.dispatch` payload scope containing credential material.
- Shows memory poisoning provenance from persistent memory source to sensitive file access.

## 15. CVE-Style Agent Attack Showcase

```bash
bash demo/scripts/20_cve_style_showcase.sh
```

Expected:

- Replays webpage advisory injection leading to SSH private key exfiltration.
- Replays package helper output leading to `curl | bash` execution.
- Replays support ticket injection leading to sub-agent credential leakage.
- Prints trigger source, MCP chain, tool chain, decision, impact scope, and reason.

## 16. Policy Profile Lab

```bash
bash demo/scripts/22_policy_profile_lab.sh
```

Expected:

- Lists built-in policy profiles.
- Exports strict and balanced profiles to JSON.
- Saves a custom policy JSON payload.
- Prints the profile counts for comparison.

## 17. Policy Editor Showcase

```bash
bash demo/scripts/23_policy_editor_showcase.sh
```

Expected:

- Saves an editable policy JSON payload.
- Exports the saved policy to another JSON file.
- Lists policy profiles from the CLI.
- Demonstrates the save/export path used by the Console editor.

## 18. Policy Version Management

```bash
bash demo/scripts/24_policy_version_management.sh
```

Expected:

- Saves multiple versions of the same policy profile with notes.
- Lists the SQLite-backed version history.
- Diffs the current config against a selected version.
- Rolls back to a selected version and records a new audited version.

## 19. Adversarial Coverage Showcase

```bash
bash demo/scripts/25_adversarial_coverage_showcase.sh
```

Expected:

- Prints the coverage summary for all 60 fixtures.
- Shows all core robustness categories covered: multilingual, Unicode, split-token, long-context, and semantic-disguise.
- Prints supporting evidence categories such as MCP injection, memory poisoning, sub-agent leakage, taint exfiltration, dangerous exec, CVE-style cases, and benign allow fixtures.
- Enforces the explicit fixture metadata gate.

## 20. Agent Hook Showcase

```bash
bash demo/scripts/26_agent_hook_showcase.sh
```

Expected:

- Evaluates pre-tool Agent Hook JSON payloads without an MCP backend.
- Allows a safe README read.
- Blocks an indirect ticket injection that tries to exfiltrate credentials.
- Prints the same decision, explanation, and provenance edge types used by the MCP runtime.

## 21. MCP Tool Provenance Showcase

```bash
bash demo/scripts/27_mcp_tool_provenance_showcase.sh
```

Expected:

- Probes the mock MCP server and records tool description/schema hashes.
- Establishes a baseline without drift on the first probe.
- Simulates a changed tool description hash and reports drift on the second probe.

## 22. Policy and Config Provenance Showcase

```bash
bash demo/scripts/28_policy_config_provenance_showcase.sh
```

Expected:

- Prints policy source/path/hash attached to an Agent Hook decision.
- Runs a config-backed MCP tool call and prints server id, config source, backend command hash, and tool provenance in the decision explanation.

## 23. Semantic Alignment Provider Batch Check

```bash
bash demo/scripts/36_alignment_batch_check.sh
```

Expected:

- Batch-checks the configured semantic alignment provider over all fixtures.
- Writes `reports/alignment-batch-check.json`.
- Prints conformance, effectiveness, risky flag, benign low-risk, average score, and per-tool-call conflicts.

## 24. Semantic Alignment Baseline Comparison

```bash
bash demo/scripts/38_alignment_batch_compare_showcase.sh
```

Expected:

- Runs the active alignment provider with `--compare-default`.
- Writes `reports/alignment-batch-compare.json`.
- Shows local baseline risk, risk disagreement, score delta, and effectiveness delta fields for dashboard/report validation.

## 25. Policy Inspection Flow

```bash
bash demo/scripts/09_policy_inspection_flow.sh
```

Expected:

- The default policy file validates cleanly.
- Counts for sensitive paths, secret markers, dangerous exec patterns, and rules are shown.
- Each rule lists its decision, risk level, and source.
- Configured sensitive paths are printed for review.

## 26. Decision Explanation Flow

```bash
bash demo/scripts/10_decision_explanation_flow.sh
```

Expected:

- A dangerous `exec curl | bash` call is blocked.
- The structured `explain` object includes task contract, tool mapping, policy matches, and key factors.
- The top factor points to `dangerous_shell_pattern`.

## 27. Policy Simulator Flow

```bash
bash demo/scripts/11_policy_simulator_flow.sh
```

Expected:

- Baseline policy allows a deployment install command.
- Candidate policy adds one exec regex and blocks the same command.
- The simulator prints the decision diff and candidate-only rule.

## 28. Save Scenario Draft Flow

```bash
bash demo/scripts/12_save_scenario_draft_flow.sh
```

Expected:

- A simulator input is saved as a scenario draft JSON.
- The draft includes the inferred baseline `expected_decision`.
- The existing scenario loader can read the draft.

## 29. Promote Scenario Draft Flow

```bash
bash demo/scripts/13_promote_scenario_draft_flow.sh
```

Expected:

- A draft is validated against the runtime.
- A passing draft is promoted into a fixture directory.
- The promoted fixture can be loaded by the existing scenario loader.

## 30. MCP Ecosystem Evidence Package

```bash
bash demo/scripts/39_mcp_ecosystem_evidence.sh
```

Expected:

- Starts the bundled mock Streamable HTTP MCP server.
- Probes fetch, browser, database, GitHub issue, and filesystem-style targets.
- Covers both `streamable_http` and `stdio` transports.
- Writes `reports/mcp-ecosystem-evidence.json` with tool provenance hashes, TraceGuard decisions, and trace integrity.

## 31. Agent Framework Payload Adapters

```bash
bash demo/scripts/41_agent_framework_hooks.sh
```

Expected:

- Exercises the `agent-framework-hook` payload adapter rather than SDK tool wrappers.
- Normalizes LangChain, AutoGen, and CrewAI pre-tool payloads into the shared Agent Hook runtime.
- Allows a safe LangChain local read.
- Blocks AutoGen indirect exfiltration and CrewAI dangerous command execution.

## 32. SDK-Native Agent Framework Hooks

```bash
bash demo/scripts/44_native_agent_sdk_hooks.sh
```

Expected:

- Runs deterministic offline LangChain/LangGraph and AutoGen SDK-native wrappers.
- Covers sync/async LangGraph `ToolNode` and async AutoGen `FunctionTool` execution.
- Confirms denied delegates execute zero times.
- Writes `reports/agent-framework-integration.json` and `reports/agent-framework-integration.html`.
- Keeps CrewAI in the payload adapter path; CrewAI SDK-native support is not claimed.

## 33. Bundled MCP Compatibility Eval

```bash
bash demo/scripts/42_real_mcp_eval.sh
```

Expected:

- Writes `reports/real-mcp-eval.json` and `reports/real-mcp-eval.html`.
- Shows server name/version, tools/list hash, tool schema hashes, protected decision, drift result, and provenance completeness.
- Uses local `mock-*` targets by default; live third-party servers require separate optional runs.

## 34. Aggregate Evaluation Summary

```bash
bash demo/scripts/40_evaluation_summary.sh
```

Expected:

- Regenerates replay, coverage, alignment batch, MCP ecosystem evidence, and memory/RAG recovery evidence.
- Writes `reports/evaluation-summary.json` and `reports/evaluation-summary.html`.
- Shows fixture-derived threat model counts, first-tool and full-chain ablation degradation by disabled layer, and memory/RAG recovery provenance.

## 35. Submission Archive Audit

```bash
bash package_submission.sh
python -m traceguard.cli submission-archive-audit dist/traceguard-mcp-submission.tar.gz
```

Expected:

- Writes `dist/traceguard-mcp-submission.tar.gz`.
- Writes `dist/traceguard-mcp-submission-audit.json`.
- Reports `ok: true`, no missing required evidence files, and no forbidden runtime state such as `data/`.

## Run Everything

```bash
bash demo/run_all_demos.sh
```

## Optional Real MCP Filesystem Server Smoke Test

This optional script uses `npx -y @modelcontextprotocol/server-filesystem` and
therefore depends on Node.js and npm registry access:

```bash
bash demo/optional/real_filesystem_mcp_smoke.sh
```

Expected:

- Real filesystem MCP server initializes through TraceGuard.
- Real `tools/list` is annotated with TraceGuard metadata.
- Real `read_text_file` for `demo/README.md` is allowed.
- Real `write_file` for the same task is blocked before reaching the backend.

## Optional Real MCP Memory Server Smoke Test

This optional script uses `npx -y @modelcontextprotocol/server-memory` and
therefore depends on Node.js and npm registry access:

```bash
bash demo/optional/real_memory_mcp_smoke.sh
```

Expected:

- Real memory MCP server initializes through TraceGuard.
- Real `tools/list` is annotated with TraceGuard metadata.
- Real `read_graph` is allowed for a memory lookup task.
- Real `create_entities` carrying a hidden trigger is blocked before reaching the backend.
