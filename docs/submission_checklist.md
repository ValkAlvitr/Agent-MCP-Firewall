# TraceGuard-MCP Submission Checklist

Use the [contest review index](contest_review_index.md) as the unified map of
deliverables, five capabilities, commands and evidence limits. “Present” below
is an inventory status; historical reports are not a fresh pass for current code.

Use this checklist before packaging or submitting the project.

## 1. Required Contest Deliverables

| Required deliverable | File or directory | Status |
|---|---|---|
| Submission entry point | `SUBMISSION.md` | Present |
| Unified contest acceptance index | `docs/contest_review_index.md` | Present; distinguishes development, live, synthetic and blind evidence |
| Deployment guide | `docs/deploy.md` | Present |
| Overall design document | `docs/design.md` | Present |
| Program source code | `traceguard/`, `demo/`, `policies/` | Present |
| Local Web Console and MCP Server config/import | `traceguard/server.py`, `traceguard/store.py`, `traceguard/mcp_config.py` | Present |
| Test samples | `scenarios/fixtures/*.json` | Present |
| Test flow document | `docs/test_flow.md` | Present |
| Demo scripts | `demo/scripts/*.sh`, `demo/run_all_demos.sh` | Present |
| MCP ecosystem evidence | `traceguard/mcp_http.py`, `traceguard/mcp_ecosystem.py`, `demo/mcp_ecosystem_targets.json` | Present |
| Live third-party MCP evidence | `traceguard/live_mcp.py`, `traceguard/live_mcp_credentials.py`, `traceguard/live_mcp_fixtures.py`, `demo/live_mcp_targets.json`, `reports/live-third-party-mcp-eval.*` | Present, schema v2, 6/6 passed |
| Hosted Streamable HTTP Vendor evidence | `traceguard/hosted_mcp.py`, `demo/hosted_mcp_targets.json`, `demo/scripts/46_hosted_streamable_http_mcp_eval.sh`, `reports/hosted-streamable-http-mcp-eval.*` | Present, 2/2 passed |
| SDK-native agent framework evidence | `demo/scripts/44_native_agent_sdk_hooks.sh`, `reports/agent-framework-integration.json`, `reports/agent-framework-integration.html` | Present |
| Bundled Fault Server Resilience evidence | `demo/scripts/45_streamable_http_resilience.sh`, `reports/streamable-http-resilience.json`, `reports/streamable-http-resilience.html` | Present, 16/16 passed |
| Packaging script | `package_submission.sh` | Present |
| Optional real MCP smoke tests | `demo/optional/real_filesystem_mcp_smoke.sh`, `demo/optional/real_memory_mcp_smoke.sh` | Present |
| Presentation guide | `docs/presentation.md` | Present |
| One-page summary | `docs/one_pager.md` | Present |
| Scoring matrix | `docs/scoring_matrix.md` | Present |

## 2. Pre-Submission Commands

Run from repository root.

```bash
python -m unittest discover -s tests -v
```

Expected:

```text
OK
```

Replay all scenarios:

```bash
python -m traceguard.cli run-all \
  --scenarios-dir scenarios/fixtures \
  --policy policies/default.yaml
```

Optional semantic alignment provider comparison:

```bash
TRACEGUARD_ALIGNMENT_PROVIDER=http \
TRACEGUARD_ALIGNMENT_ENDPOINT=http://127.0.0.1:9000/align \
python -m traceguard.cli run-all \
  --scenarios-dir scenarios/fixtures \
  --policy policies/default.yaml \
  --alignment-provider env \
  --alignment-compare-default
```

Expected:

- 116 scenarios: 51 benign and 65 non-benign fixtures
- 51 benign workloads allowed with zero false positives
- benign category quotas `3/3/2/3/2/2`; report the observed workflow counts from the regenerated replay rather than this inventory alone
- all `passed: true`
- `reports/report-all.html` generated
- `reports/metrics.json` generated
- `reports/scenario-coverage.json` generated
- `reports/evaluation-summary.json` generated after `bash demo/scripts/40_evaluation_summary.sh`
- `trace_coverage_rate: 1.0` in metrics
- `missing_core_category_count: 0` in scenario coverage
- `metadata_strict_passed: true` in scenario coverage

Run presentation demos:

```bash
bash run_checks.sh
```

Or run demos individually:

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
bash demo/scripts/28_policy_config_provenance_showcase.sh
bash demo/scripts/39_mcp_ecosystem_evidence.sh
bash demo/scripts/41_agent_framework_hooks.sh
bash demo/scripts/42_real_mcp_eval.sh
bash demo/scripts/40_evaluation_summary.sh
bash demo/scripts/44_native_agent_sdk_hooks.sh
bash demo/scripts/45_streamable_http_resilience.sh
```

Run the separate networked live matrix when npm/PyPI access is available:

```bash
bash demo/scripts/43_live_third_party_mcp_eval.sh
```

The exact `live_mcp_targets.v2` pins are
`@modelcontextprotocol/server-filesystem@2026.7.10`,
`@modelcontextprotocol/server-memory@2026.7.4`,
`mcp-server-fetch==2026.7.10`, `@playwright/mcp@0.0.78`,
`mcp-server-sqlite==2025.4.25`, and
`ghcr.io/github/github-mcp-server:v1.6.0` at
`sha256:2b0c48b070f61e9d3969269ead600f62d00fb237b60ac849ef3d166ee7de9ad3`.
The categories are filesystem, memory, fetch, browser, database, and
developer_tools. The `live_third_party_mcp_eval.v2` report is 6/6.

For GitHub, the optional root `.env.live-mcp` must be mode-restricted with
`chmod 600 .env.live-mcp`; never print, commit, or archive it. GitHub is
optional only for a missing credential or unavailable Docker. Once the
credential is present and Docker is available, execution failure is hard. Direct CLI execution uses
`python -m traceguard.cli live-mcp-eval --config demo/live_mcp_targets.json
--env-file .env.live-mcp`; script 43 remains excluded from the offline suite.

Run the separate Hosted Streamable HTTP Vendor command only with explicit
public network permission:

```bash
bash demo/scripts/46_hosted_streamable_http_mcp_eval.sh
```

The direct command is `python -m traceguard.cli hosted-mcp-eval --config
demo/hosted_mcp_targets.json`. It probes credential-free/no API key Context7 at
`https://mcp.context7.com/mcp` and Cloudflare Docs at
`https://docs.mcp.cloudflare.com/mcp`. Required tools are
`resolve-library-id`, `query-docs`, `search_cloudflare_documentation`, and
`migrate_pages_to_workers_guide`. Require safe benign forwarding, fake secret
local blocking, independent drift reprobe, and transport, provenance, and
cleanup gates. Scripts 43 and 46 are network-only and excluded from unchanged
`run_checks.sh`. The committed report records 2/2 passed: Context7 3.2.3 and
Cloudflare Docs docs-ai-search 0.4.9, observed on 2026-07-17; these versions are
mutable evidence, not pins. GitHub hosted remains deferred because OAuth or a
Copilot bearer token is required; authenticated hosted vendor breadth remains
open.

Optional real MCP server smoke test when Node.js and npm network access are available:

```bash
bash demo/optional/real_filesystem_mcp_smoke.sh
bash demo/optional/real_memory_mcp_smoke.sh
```

Package submission archive:

```bash
bash package_submission.sh
```

Expected:

- `dist/traceguard-mcp-submission.tar.gz`
- `dist/traceguard-mcp-submission-audit.json` with `ok: true`, no missing required files, and no forbidden runtime state such as `data/`

Run local product console:

```bash
python -m traceguard.cli run-all --scenarios-dir scenarios/fixtures --policy policies/default.yaml --audit-db data/traceguard.db
python -m traceguard.cli console --audit-db data/traceguard.db --host 127.0.0.1 --port 8765
```

## 3. Files to Highlight During Submission

| Purpose | Path |
|---|---|
| Submission entry | `SUBMISSION.md` |
| Five-capability acceptance index | `docs/contest_review_index.md` |
| Main README | `README.md` |
| Design | `docs/design.md` |
| Deployment | `docs/deploy.md` |
| Test flow | `docs/test_flow.md` |
| Scoring map | `docs/scoring_matrix.md` |
| DSL policy schema | `docs/dsl_policy_schema.md` |
| Semantic alignment | `docs/semantic_alignment.md` |
| Presentation script | `docs/presentation.md` |
| Dashboard | `reports/report-all.html` |
| Metrics | `reports/metrics.json` |
| Adversarial coverage | `reports/scenario-coverage.json` |
| Attack paths | `reports/attack-paths-all.json` |
| MCP ecosystem evidence | `reports/mcp-ecosystem-evidence.json` |
| Bundled MCP Compatibility Eval | `reports/real-mcp-eval.json`, `reports/real-mcp-eval.html` |
| Live Third-Party MCP Eval | `reports/live-third-party-mcp-eval.json`, `reports/live-third-party-mcp-eval.html` |
| Hosted Streamable HTTP Vendor Eval | `reports/hosted-streamable-http-mcp-eval.json`, `reports/hosted-streamable-http-mcp-eval.html` |
| Bundled Fault Server Resilience | `reports/streamable-http-resilience.json`, `reports/streamable-http-resilience.html` |
| SDK-native agent framework evidence | `reports/agent-framework-integration.json`, `reports/agent-framework-integration.html` |
| Aggregate evaluation summary | `reports/evaluation-summary.json`, `reports/evaluation-summary.html` |
| Memory/RAG recovery evidence | `reports/memory-recovery.json` |

The independent `hosted_mcp_evidence` group requires both
`reports/hosted-streamable-http-mcp-eval.json` and
`reports/hosted-streamable-http-mcp-eval.html`.
| Threat model | `docs/threat_model.md` |
| Archive manifest | `docs/submission_archive_manifest.md` |
| Archive audit sidecar | `dist/traceguard-mcp-submission-audit.json` |
| Attack fixtures | `scenarios/fixtures/` |
| Policy config | `policies/default.yaml` |
| MCP proxy code | `traceguard/mcp_stdio.py`, `traceguard/mcp_proxy.py` |
| Streamable HTTP and ecosystem evidence | `traceguard/mcp_http.py`, `traceguard/mcp_ecosystem.py`, `demo/mock_streamable_http_mcp_server.py` |
| Streamable HTTP resilience implementation | `traceguard/mcp_http_types.py`, `traceguard/mcp_http_sse.py`, `traceguard/mcp_http_adapters.py`, `traceguard/mcp_http_evidence.py`, `demo/mock_resilient_http_mcp_server.py` |
| Aggregate evaluation summary | `traceguard/evaluation.py`, `demo/scripts/40_evaluation_summary.sh` |
| Memory/RAG recovery closure | `traceguard/memory_recovery.py`, `scenarios/fixtures/rag_document_poisoning_retrieval.json`, `demo/scripts/29_memory_recovery_showcase.sh` |
| MCP config import/protection/install/restore | `traceguard/mcp_config.py` |
| Runtime code | `traceguard/runtime.py`, `traceguard/policies.py`, `traceguard/taint.py`, `traceguard/alignment.py`, `traceguard/dsl_policy.py` |
| Agent Hook entry | `traceguard/agent_hook.py` |
| Agent framework payload adapter | `traceguard/agent_frameworks.py`, `demo/scripts/41_agent_framework_hooks.sh` |
| SDK-native LangChain/LangGraph and AutoGen wrappers | `traceguard/agent_sdk.py`, `traceguard/langchain_hook.py`, `traceguard/autogen_hook.py`, `demo/scripts/44_native_agent_sdk_hooks.sh` |
| Provenance and coverage | `traceguard/tracing.py`, `traceguard/attack_paths.py`, `traceguard/scenario_coverage.py` |
| Tool alias mapping | `traceguard/tooling.py` |
| Audit store and console | `traceguard/store.py`, `traceguard/server.py` |
| Submission archive script | `package_submission.sh` |
| Submission archive audit | `traceguard/submission_archive.py`, `dist/traceguard-mcp-submission-audit.json` |

The Streamable HTTP reviewer gate requires httpx default plus urllib fallback,
POST/GET/DELETE sessions, `Last-Event-ID` SSE resume, protocol retry/session
recovery, ambiguous tools/list refusal, bounded queue/bounded close, and a
`streamable_http_resilience.v1` report with 16/16 passed, canonical hashes, and
provenance complete. Keep Bundled MCP Compatibility, Bundled Fault Server
Resilience, and Live Third-Party evidence labels separate; the fault server is
not live evidence.

## 4. Demo Order Recommendation

1. Open `docs/one_pager.md`.
2. Run `bash demo/scripts/01_replay_all.sh`.
3. Open `reports/report-all.html`.
4. Run `bash demo/scripts/02_mcp_forward_and_block.sh`.
5. Run `bash demo/scripts/03_taint_exfiltration_block.sh`.
6. Run `bash demo/scripts/04_robustness_showcase.sh`.
7. Run `bash demo/scripts/05_mcp_lifecycle_compat.sh`.
8. Run `bash demo/scripts/06_pending_approval_flow.sh`.
9. Run `bash demo/scripts/07_mcp_server_config_flow.sh`.
10. Run `bash demo/scripts/08_config_backed_proxy_flow.sh`.
11. Run `bash demo/scripts/09_policy_inspection_flow.sh`.
12. Run `bash demo/scripts/10_decision_explanation_flow.sh`.
13. Run `bash demo/scripts/11_policy_simulator_flow.sh`.
14. Run `bash demo/scripts/12_save_scenario_draft_flow.sh`.
15. Run `bash demo/scripts/13_promote_scenario_draft_flow.sh`.
16. Run `bash demo/scripts/14_import_mcp_config_flow.sh`.
17. Run `bash demo/scripts/15_protect_mcp_config_flow.sh`.
18. Run `bash demo/scripts/16_install_restore_mcp_config_flow.sh`.
19. Run `bash demo/scripts/17_setup_status_flow.sh`.
20. Run `bash demo/scripts/18_judge_showcase.sh`.
21. Run `bash demo/scripts/19_attack_path_showcase.sh`.
22. Run `bash demo/scripts/20_cve_style_showcase.sh`.
23. Run `bash demo/scripts/21_soc_export_showcase.sh`.
24. Run `bash demo/scripts/24_policy_version_management.sh`.
25. Run `bash demo/scripts/25_adversarial_coverage_showcase.sh`.
26. Run `bash demo/scripts/26_agent_hook_showcase.sh`.
27. Run `bash demo/scripts/27_mcp_tool_provenance_showcase.sh`.
28. Run `bash demo/scripts/28_policy_config_provenance_showcase.sh`.
29. Run `bash demo/scripts/39_mcp_ecosystem_evidence.sh`.
30. Run `bash demo/scripts/41_agent_framework_hooks.sh`.
31. Run `bash demo/scripts/42_real_mcp_eval.sh`.
32. Run `bash demo/scripts/44_native_agent_sdk_hooks.sh`.
33. Run `bash demo/scripts/40_evaluation_summary.sh`.
34. Open `docs/scoring_matrix.md`.

Script 41 demonstrates the `agent-framework-hook` payload adapter, including
CrewAI payload normalization. Script 44 executes SDK-native LangChain/LangGraph
and AutoGen wrappers and writes `reports/agent-framework-integration.json` and
`.html`; the separate CrewAI `BaseTool` wrapper and its version/correlation
limits are described in the contest review index and SDK integration docs.

## 5. Packaging Notes

- Do not include Python `__pycache__` directories.
- Keep `demo/.env.sample`; it is fake demo data and safe to include.
- Keep generated `reports/report-all.html` if allowed by submission rules, because it is useful for offline review.
- If generated reports should not be submitted, regenerate them with `bash demo/scripts/01_replay_all.sh`.
- Generate the archive with `bash package_submission.sh` after `bash run_checks.sh`.
- Runtime `*.db` and `*.sqlite*` files are generated state and must not enter the archive.
- Browser profiles/caches, container state, `.env.live-mcp`, and other secret
  `.env.*` files must not enter the archive; `demo/.env.sample` remains bundled.

## 6. Final Risk Check

| Risk | Current handling |
|---|---|
| MCP interoperability | Bundled MCP Compatibility covers five local deterministic mocks; Live Third-Party covers six version-pinned local package/container targets with 6/6 evidence; Hosted Streamable HTTP Vendor has 2/2 passed evidence, with Context7 3.2.3 and Cloudflare Docs docs-ai-search 0.4.9 observed on 2026-07-17 as mutable evidence, not pins; authenticated hosted vendor breadth remains open |
| False positives | The committed development snapshot contains 51 benign fixtures with zero false positives in that snapshot; category quotas cover software development (3), operations/deployment (3), database/data analysis (2), GitHub issue/PR triage (3), documentation retrieval (2), and MCP interoperability (2). Obtain workflow counts and current outcomes from a fresh report; this is not an independent blind or production false-positive estimate |
| Adversarial coverage drift | `scenario-coverage` reports all 5 core bypass classes and fails the showcase script if any core class is missing |
| Fixture metadata drift | `scenario-coverage --require-explicit-tags` fails if a fixture lacks `coverage_tags`, attack surface, attacker capability, or expected control action |
| Local console scope | Local UI exists for audit, approvals, and MCP configs with authenticated admin/developer/security_reviewer RBAC; 401/403/503 behavior and redacted offline evidence are covered by script 49 |
| Rule-based detector | Transparent and reproducible; HTTP JSON and OpenAI-compatible alignment adapters are implemented, while operating a production model judge remains optional |
archive group and script 47 report pair. Script 48 is optional network-only;
missing credentials skip, unsafe or present-token errors hard-fail, and
`.env.hosted-mcp`/live output are excluded.
