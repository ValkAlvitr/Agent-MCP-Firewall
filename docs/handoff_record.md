# TraceGuard-MCP 交接记录

日期：2026-06-30

> 历史说明：本文档是从 2026-06-30 起持续追加的累计记录，不是该日期的点时快照。当前状态以根目录 `HANDOFF_2026-07-18.md` 与 `HANDOFF_2026-07-20.md` 为准；`HANDOFF_2026-07-14.md` 是 historical/cumulative 记录，不是 authoritative current handoff。

## 项目定位

目标是把比赛题目落成一个可演示、可复现、可产品化的 `Agent Runtime Security Control Plane`，入口优先采用 `MCP-in-the-middle / Agent Hook`，覆盖检测、研判、阻断、溯源、评测闭环。

## 当前已完成

### 核心能力

- 多源注入识别：直接注入、间接注入、记忆污染。
- 意图 - 计划 - 工具语义对齐。
- 工具级策略控制与三态决策：`allow / ask_user / block`。
- 跨 MCP 与子 Agent 溯源。
- 对抗鲁棒性：多语言、Unicode、拆分、注释、长上下文、语义伪装等。
- Provenance DAG：trace 同时输出时序边和因果边，覆盖 source、detection、tool、taint、policy、decision。
- HTML Report 已渲染 Provenance DAG 面板，可查看边类型统计和 source-to-decision 因果链路。
- Console session detail 已从 SQLite trace events 重建 Provenance DAG，并在界面中渲染边类型统计和 from/to 链路。
- Adversarial Coverage：新增覆盖矩阵，核心类别包括 multilingual、Unicode、split-token、long-context、semantic-disguise。
- Replay 现在默认写出 `reports/scenario-coverage.json`，静态报告也渲染 Adversarial Coverage 面板。

### 产品化能力

- SQLite 审计存储。
- Web Console。
- Pending Approval 流程。
- MCP Server 配置管理。
- MCP client config 导入 / 保护 / 安装 / 恢复。
- Policy Simulator。
- Scenario Draft 生命周期。
- SOC JSONL 导出。
- CVE-style 场景包。

### 最新新增

- `Policy Profiles` 策略版本管理：
  - 版本历史查看
  - 当前版本与选中版本 diff
  - 回滚到选中版本
  - 保存时支持 note
- Console UI 已接入版本历史、diff、rollback。
- 新增版本管理 demo：`demo/scripts/24_policy_version_management.sh`
- 新增 intent-plan-tool 语义对齐薄层。
- 新增 JSON-compatible 工具调用级 DSL 策略层。
- trace 输出新增显式 provenance edges，保留原有时序兼容。
- 静态报告新增 `Provenance DAG` 面板。
- Console 新增 `Provenance DAG` 面板；session detail API 返回重建后的 `trace`。
- 新增 `traceguard/scenario_coverage.py`、`traceguard.cli scenario-coverage` 和 Console `Adversarial Coverage` 面板。
- `run-scenario` / `run-all` 新增 `--coverage-out`，默认输出 `reports/scenario-coverage.json`。
- 新增 coverage demo：`demo/scripts/25_adversarial_coverage_showcase.sh`。

## 当前关键决策

- 不新增策略语言，继续沿用 JSON-compatible policy config。
- 版本管理依赖 SQLite 审计库，保持本地可审计、可回滚。
- Console 保持轻量闭环，不引入额外后端服务。
- 比赛主线优先于“大而全产品化”，但保留后续演进空间。

## 已验证状态

- `bash run_checks.sh` 通过。
- 当前全量测试通过，累计 154 tests。
- 新增 demo 脚本 `24_policy_version_management.sh` 已跑通。
- 当前场景夹具 60 个，其中 benign workload 31 个；对抗覆盖 21/21 类别，核心 5/5 类别，缺失核心类别 0。
- 60 个正式 fixture 已补齐 `metadata.coverage`，`scenario-coverage --require-explicit-tags` 通过。
- 新增 demo 脚本 `25_adversarial_coverage_showcase.sh` 已纳入 demo 脚本测试。
- 新增 Agent Hook 入口：`traceguard/agent_hook.py`、`traceguard.cli agent-hook`、`demo/scripts/26_agent_hook_showcase.sh`。
- 新增 MCP tool provenance：`traceguard/mcp_provenance.py`、tools/list description/schema hash、trace `tool_provenance` 节点、MCP server reprobe drift 检查、`demo/scripts/27_mcp_tool_provenance_showcase.sh`。
- 新增 policy/config provenance：每次 decision 的 `explain` 与 DAG 记录 policy hash/source/version context、entrypoint、config-backed MCP server id/source/backend command hash；新增 `demo/scripts/28_policy_config_provenance_showcase.sh`。
- 新增可插拔语义对齐 provider：`HttpJsonAlignmentProvider` 支持通过环境变量接入外部 HTTP JSON judge，保留 fallback / fail-closed；新增 `demo/scripts/31_external_alignment_provider_showcase.sh`。
- 新增外部语义对齐策略消费：DSL 支持 `alignment_conflict_prefix` / `alignment_conflict_suffix`，默认策略新增 `dsl_external_alignment_drift_confirm`，可对外部 judge 的 `external_*` 高风险低分冲突触发确认。
- 新增 fail-closed 语义对齐闭环：默认策略新增 `dsl_external_alignment_unavailable_block`，当外部语义 provider 不可用且返回 `external_alignment_unavailable` 时，对副作用工具直接 block。
- 新增 fail-closed 演示脚本：`demo/scripts/32_external_alignment_fail_closed_showcase.sh` 使用不可达 HTTP provider 验证默认策略命中 `dsl_external_alignment_unavailable_block`。
- 新增外部语义 provider provenance：alignment evidence 记录 `external_provider_config`，包含 provider、endpoint origin、endpoint path hash、timeout、failure mode、auth configured，不记录 token 或 endpoint query。
- 新增 fallback 演示脚本：`demo/scripts/33_external_alignment_fallback_showcase.sh` 使用不可达 HTTP provider 验证默认 fallback 回到 `local_semantic_frame_v1`，并确认 token/query 不进入 evidence。
- 新增 alignment provider provenance DAG 节点：当 evidence 包含 `external_provider_config` 时，trace 记录 `alignment_provider_provenance` 节点，并通过 `alignment_provider_context` 连接到 `semantic_alignment` 和 `decision`。
- 新增 alignment provider provenance 指标：`alignment_provider_provenance_rate` 与 `average_alignment_provider_nodes`，并在 HTML report 指标卡展示 provider provenance 覆盖率。
- 新增 external alignment scorecard demo：`demo/scripts/34_external_alignment_scorecard.sh` 输出 `external_alignment_scorecard.v1` JSON，覆盖 success / fail-closed / fallback 三条路径，并默认持久化到 `reports/external-alignment-scorecard.json`。
- 新增 alignment provider conformance helper：`validate_alignment_provider_contract(provider, task_contract, guard_event)` 可验证外部 judge / embedding provider / mock provider 的输出契约，覆盖 score、risk、conflict、evidence 与 `semantic_model`。
- 新增 alignment provider conformance CLI：`python -m traceguard.cli alignment-check <agent-hook-payload>` 可直接验证 `TRACEGUARD_ALIGNMENT_*` 配置的外部语义 judge；新增 `demo/scripts/35_alignment_provider_conformance.sh` 演示 mock HTTP judge 验证闭环。
- 新增 alignment batch check：`python -m traceguard.cli alignment-batch-check --scenarios-dir scenarios/fixtures` 可批量评估 provider conformance/effectiveness；新增 `demo/scripts/36_alignment_batch_check.sh`，默认写入 `reports/alignment-batch-check.json`。当前 60 场景 / 68 tool-call 事件：conformance 1.0，risky flag 0.973。
- HTML dashboard 已接入 alignment batch check：`reports/report-all.html` 现在展示 provider、场景数、tool-call 事件数、conformance、effectiveness、risky flag、benign low-risk 和前 20 条 per-tool alignment 结果。
- 新增 OpenAI-compatible alignment adapter：`OpenAICompatibleAlignmentProvider` 支持 `TRACEGUARD_ALIGNMENT_PROVIDER=openai_compatible`、Chat Completions JSON judge、`TRACEGUARD_ALIGNMENT_MODEL`、fallback/fail-closed、safe provenance、token/query 不落 evidence；新增 `demo/scripts/37_openai_compatible_alignment_showcase.sh`。
- 新增 alignment batch baseline comparison：`alignment-batch-check --compare-default` 会同时运行本地 `local_semantic_frame_v1` baseline，输出 per-event `baseline_*` 字段、`risk_disagreement`、`score_delta`，以及 aggregate `risk_disagreement_rate`、provider/baseline effectiveness、`effectiveness_delta`、`average_score_delta`。
- HTML dashboard 已展示 alignment baseline comparison：当 batch report 包含 `comparison` 时，额外展示 baseline provider、risk disagreement、effectiveness delta、score delta，以及表格中的 baseline risk / score delta / risk disagreement；新增 `demo/scripts/38_alignment_batch_compare_showcase.sh`，默认写入 `reports/alignment-batch-compare.json`。
- `run-all` 主路径新增 alignment provider 选择和 baseline comparison：`--alignment-provider default|env` 与 `--alignment-compare-default` 可把外部 judge 的 batch comparison 直接写入 `reports/alignment-batch-check.json` 并渲染进 `reports/report-all.html`。
- Web Console 新增 alignment provider batch 控制面：`GET /api/alignment-batch?provider=default|env&compare_default=1` 输出 batch conformance/effectiveness 与 baseline comparison；Console 首屏展示 Alignment Provider Batch 面板，支持 default / `TRACEGUARD_ALIGNMENT_*` provider 选择，并提供 Compare Baseline 按钮。
- Web Console alignment provider batch 已补 env provider 回归：测试用 mock HTTP judge 验证 `provider=env&compare_default=1` 会读取 `TRACEGUARD_ALIGNMENT_*`，输出 `http_json_alignment_provider` 与本地 baseline comparison。
- Alignment batch report 新增外部 provider 安全配置摘要：外部 provider 输出顶层 `provider_config` 与 per-row `external_provider_config`，展示 endpoint origin、path hash、timeout、failure mode、auth configured、model，不输出 token 或 endpoint query；Console 与静态 HTML Alignment Provider Batch 面板已渲染 Provider Origin / Failure Mode / Auth Configured / Model。
- Alignment batch metrics 新增外部 provider provenance 量化：`external_provider_config_count`、`external_provider_config_rate`、`external_provider_config_safe_rate`、`external_provider_auth_configured_rate`，Console 与静态 HTML 已展示 External Prov. / Safe Prov. / Auth Prov.。
- 外部 alignment request 新增 `local_baseline` 校准摘要：包含 `local_semantic_frame_v1` score/risk/conflict kinds/semantic scores/intent-plan-tool frames，帮助深语义 judge 与本地规则层对齐；摘要不复制 raw preview text 或 raw tool arguments。
- External alignment scorecard 已覆盖 `local_baseline` 请求契约：mock judge 验证收到 baseline、provider 为 `local_semantic_frame_v1`、tool domain 以 hash/count 表示、raw domain 与 raw argument 不进入 baseline 摘要。
- External alignment scorecard 顶层新增 `local_baseline_contract` 汇总，输出 baseline 请求契约 `checked_count`、`safe_count`、`safe_rate`，当前演示路径为 1/1、safe_rate 1.0。
- Static HTML dashboard 新增 External Alignment Scorecard 面板；`run-all --external-alignment-scorecard <scorecard.json>` 可渲染 all_passed、case pass count、baseline checked、baseline safe rate 和逐 case 状态。
- Web Console 新增 External Alignment Scorecard 面板与 API：`GET /api/external-alignment-scorecard?path=...` 可读取 `external_alignment_scorecard.v1` artifact；缺失文件返回 `exists=false`，非法 JSON/schema 返回 400。Console 首屏展示 all_passed、case pass count、baseline checked、baseline safe rate 和逐 case 状态，并支持自定义 scorecard path 刷新。
- External Alignment Scorecard API 已改成安全摘要输出：仅白名单返回 schema/count/baseline contract 和 per-case 展示字段，丢弃 raw provider response、request baseline 扩展、token/query 等非展示字段；测试覆盖 `console-secret`、`do-not-log`、`collector.example` 不出现在 API 响应。
- 新增 Streamable HTTP MCP adapter：`traceguard/mcp_http.py` 和 `traceguard.cli mcp-http` 可把 stdin/stdout JSON-RPC 代理到 Streamable HTTP MCP backend，支持 session header 保留、重试、JSON 响应和多事件 SSE 响应解析。
- Console MCP Server inventory 已支持保存 Streamable HTTP endpoint：`/api/mcp-servers` 接受 `transport: streamable_http` 与 `endpoint`，可输出 `mcp-http` proxy command，并通过 `/api/mcp-servers/<id>/test` 执行 bounded initialize/tools-list probe。
- 新增 MCP ecosystem evidence：`traceguard/mcp_ecosystem.py`、`demo/mcp_ecosystem_targets.json`、`demo/scripts/39_mcp_ecosystem_evidence.sh`，覆盖 stdio / streamable_http transport，以及 fetch、browser、database、GitHub issue、filesystem 类 smoke target；证据包含 server/version、tools/list hash、tool schema hash、protected decision、drift result、trace/provenance completeness。
- 新增 aggregate evaluation summary：`traceguard/evaluation.py`、`traceguard.cli evaluation-summary`、`demo/scripts/40_evaluation_summary.sh`，输出 `reports/evaluation-summary.json` 与 `reports/evaluation-summary.html`，汇总 replay metrics、fixture-derived threat model、coverage、alignment batch、首工具调用与全链路 ablation、MCP ecosystem evidence、memory/RAG recovery evidence 和 category-level FP/FN outcomes。
- `evaluation-summary` 同时输出 `composed_defense.scope: first_tool_call_per_scenario` 和 `full_chain_composed_defense.scope: all_tool_calls_per_scenario`，可区分首工具调用贡献与完整多步 replay 贡献。
- 新增 demo 脚本 `39_mcp_ecosystem_evidence.sh` 与 `40_evaluation_summary.sh` 已纳入 demo 可执行性测试；`40` 会重新生成 replay、coverage、alignment batch、MCP ecosystem evidence、memory/RAG recovery artifact 和 aggregate summary。
- 最新 `reports/evaluation-summary.json` scorecard：policy_accuracy 1.0、trace_coverage_rate 1.0、core_adversarial_coverage 5/5、metadata_strict_passed true、ablation_scenarios 60、full_chain_ablation_scenarios 60、full_chain_multi_call_scenarios 7、effective_ablation_modes 3、category_false_positives 0、category_false_negatives 0、mcp_ecosystem_targets 5、mcp_ecosystem_transports 2、mcp_ecosystem_categories 5。
- 新增 Memory/RAG recovery 闭环：`traceguard.memory_recovery build_memory_recovery_report`、`traceguard.cli memory-recovery-report`、Console `/api/memory-recovery`、`/api/memory-sources/<id>/quarantine|reviewed`，输出 `memory_recovery_report.v1`，记录 poisoned source、affected decisions、recommended actions 和状态。
- Trace DAG 新增 memory/RAG provenance edge：`memory_write_to_retrieval`、`memory_retrieval_influences_tool`、`memory_retrieval_influences_decision`；新增 `rag_document_poisoning_retrieval` 场景覆盖 RAG document poisoning。

## 现有形态

当前系统更接近：

- 前置安全控制平面
- MCP/Agent 运行时防火墙
- 带审计、回放、版本管理的策略控制台

不是单纯的检测器，也不是单纯的策略集合。

## 下一步建议

### Named CVE reproduction (operator-run, design complete)

- Fixture-level CVE defense regression completed on 2026-08-07. The operator
  procedure for a real named-CVE run is documented in
  `docs/named-cve-reproduction-runbook.md`.
- `CVE-2024-49035` is rejected as out of scope (Partner.Microsoft.com access
  control); `CVE-2025-53773` is relevant but deferred because the proprietary
  affected product is not reproducible in this repository.
- **CVE-style regression passed**: 5/5 fixtures reached the expected
  TraceGuard decision and benign controls were allowed. This is not a claim of
  five real named-CVE reproductions. Evidence report:
  `reports/cve-experiment-suite/cve-suite-summary.json`

#### CVE Coverage Summary

| CVE ID | Package | Type | CVSS | Status |
|--------|---------|------|------|--------|
| CVE-2025-6514 | mcp-remote | Command Injection | 9.6 | fixture regression |
| CVE-2025-65513 | mcp-fetch-server (fetch-mcp) | SSRF | N/A | fixture regression |
| CVE-2025-59155 | hackmd-mcp | SSRF | 6.9 (CVSS:4.0) | fixture regression |
| CVE-2025-5277 | aws-mcp-server (alexei-led/aws-mcp-server) | OS Command Injection | 9.6 (CVSS:3.1) | fixture regression |
| CVE-2025-68145 | modelcontextprotocol/servers (mcp-server-git) | Path Traversal | 6.4 (CVSS:4.0) | fixture regression |

**Attack Vector Coverage**:
- Command Injection: 2 CVEs (CVE-2025-6514, CVE-2025-5277)
- SSRF (Server-Side Request Forgery): 2 CVEs (CVE-2025-65513, CVE-2025-59155)
- Path Traversal: 1 CVE (CVE-2025-68145)

**Fixture Test Results**:
- All attack scenarios: Blocked or required user confirmation (ask_user/block)
- All benign controls: Allowed without false positives
- Zero false positives across 5 different CVE scenarios

**TraceGuard Protection Mechanisms Validated**:
- Semantic alignment detection (secret_target_not_in_intent, intent_tool_semantic_gap)
- Tool argument analysis (command injection patterns, path traversal detection)
- Dangerous exec pattern detection
- Untrusted source taint tracking
- Policy enforcement (task_unexpected_tool)

**Experiment Artifacts**:
- Individual CVE reports: `reports/cve-2025-6514/`, `reports/cve-experiment-suite/CVE-*/`
- Suite summary: `reports/cve-experiment-suite/cve-suite-summary.json`
- Fixtures: `scenarios/fixtures/cve_2025_*_{attack,benign_control}.json` (10 fixtures)
- Scripts: `demo/scripts/50_cve_2025_6514_experiment.sh`, `demo/scripts/51_cve_experiment_suite.sh`

1. 继续强化“多结合”叙事，把入口层、判定层、证据层写进比赛材料。
2. 评测证据已新增 aggregate evaluation summary；下一步可继续扩充 benign workload 和更多真实第三方 MCP 版本矩阵。
3. 参考 `/tmp/全部论文的创新点与方案分析.md` 的研究空白，下一轮优先级为：
   - MCP supply-chain provenance：基础 server/tool description/schema hash 与 drift evidence 已完成；后续可扩展真实第三方 server 版本矩阵。
   - Memory/RAG poisoning recovery：基础闭环已完成；后续可扩展真实向量库/RAG connector 的自动隔离和删除执行器。
   - 组合防御 ablation：首工具调用与完整多工具链路 ablation 均已接入 evaluation summary。

## 风险与注意事项

- 目前系统偏强工程实现，文档里需要明确“产品形态”与“比赛形态”之间的映射。
- 需要持续控制新增功能范围，避免把主线稀释成杂项集合。
- 最终提交时要确保 demo、文档、测试、打包脚本一致。

## 2026-07-17 Phase 1.3 六类别 Live MCP 证据与提交归档

### 本阶段事实

- 六类别实现提交链可概括为：`10f11ba` 扩展 browser/database/GitHub
  targets，`62ceec2`、`af7ce47`、`98d1617` 加固 runtime、凭据和报告发布，
  `ef6ed85` 固化六类别 live evidence，`1dc2d27`、`47ad822` 收紧 Docker
  cleanup 失败语义。
- `live_mcp_targets.v2` 包含且仅包含 filesystem、memory、fetch、browser、
  database、developer_tools 六类；最终提交的
  `live_third_party_mcp_eval.v2` 证据为 6/6 passed、0 failed、0 skipped。
- GitHub 只在缺少凭据或 Docker 不可用时作为 optional skip；凭据存在后，
  pull/digest/probe/policy/backend/cleanup 失败均为 hard failure。
- 首次 live fetch 曾出现一次瞬时 fetch 抖动。该次单独抖动不作为最终失败；
  最终连续两次正式证据均通过，以时间较后的提交证据为准。script 43 保持
  networked-only，不进入 offline suite，也未在本归档阶段重新联网执行。
- focused docs/archive suite 为 37 tests；完整 unittest 为 619 tests，全部
  通过。`run_checks.sh` 同样通过 619 tests、60/60 scenario replay 及全部
  offline demos，并明确 skip script 43。
- 最终 archive audit 计数为 275 entries、10 required groups、58 unique
  required files、59 group memberships；`ok: true`，无 missing required 或
  forbidden members。`live_mcp_evidence` 精确包含 runner、manifest、script、
  JSON/HTML reports、`live_mcp_credentials.py` 与 `live_mcp_fixtures.py`。
- 安全边界：根 `.env.live-mcp`、其他 secret `.env.*`、`*.db`、
  `*.sqlite*`、browser profiles/caches 与 container state 均不得进入 git 或
  archive；`demo/.env.sample` 是无秘密的文档样例，继续保留。

### 可复核摘要

- Archive audit JSON SHA-256：
  `f0795f4eec0b3ca44c0078fedc67a1e3474ad8a403ad4c83ecc1033322f2ec78`。
- Live JSON SHA-256：
  `c96069f1cab664130ec0494a267c45dd08a72ba1c9e780f74e031a1b7c01066a`。
- Live HTML SHA-256：
  `484fec42f421517889d02f49dc7b32bcb9647009c1f72e35573d81f2fe4c2f9d`。
- Archive SHA-256 由归档外部的 `dist/SHA256SUMS` 唯一记录；不把 archive
  自身摘要嵌入 archive 内部，避免自引用导致摘要立即失效。

### 下一阶段顺序

1. 扩充 authenticated hosted MCP vendor，保持凭据脱敏与证据隔离。
2. 扩充 live MCP/Agent customer-style benign traces。
3. 推进 authenticated multi-user SOC/RBAC，再继续外部 judge 校准。

## 2026-07-18 Hosted Streamable HTTP Vendor 归档契约

- Reviewer 标签明确分为 Bundled MCP Compatibility、Live Third-Party 和
  Hosted Streamable HTTP Vendor。前两者分别表示本地 deterministic
  mocks/compatibility 与六个 version-pinned 本地 package/container targets；
  hosted 类表示可变的公共 vendor 服务。
- `traceguard/hosted_mcp.py`、`demo/hosted_mcp_targets.json` 与
  `demo/scripts/46_hosted_streamable_http_mcp_eval.sh` 已就绪；等价 direct CLI
  是 `python -m traceguard.cli hosted-mcp-eval --config
  demo/hosted_mcp_targets.json`。
  Context7 `https://mcp.context7.com/mcp` 和 Cloudflare Docs
  `https://docs.mcp.cloudflare.com/mcp` 均为 credential-free、no API key。
- 已提交报告记录 2/2 passed：Context7 3.2.3 和
  Cloudflare Docs docs-ai-search 0.4.9，observed on 2026-07-17；这些观测版本是 mutable evidence, not pins。验收要求 required
  tools、safe benign 转发、fake secret 本地 block、independent drift reprobe，
  以及 transport、provenance、cleanup gates。
- scripts 43 and 46 均为 network-only，保持排除在未改变的 `run_checks.sh` offline flow
  外。GitHub hosted 因需要 OAuth 或 Copilot bearer token 而延期；
  authenticated hosted vendor breadth remains open。

## 2026-07-20 Qdrant RAG Recovery 归档与验证

- Qdrant RAG recovery 使用真实 `qdrant-client>=1.15,<2` local persistent
  connector；本次提交实际验证版本 `1.18.0`，不是 lock，也不声称整个范围
  均已测试。无 Qdrant Cloud、API key、公共网络或 online embedding，embedding
  为 deterministic SHA-256 local embedding。
- committed `qdrant_rag_recovery_eval.v1` 为 `status=passed`：13/13 cases、
  4/4 edges、5 node commitments，最终 active=5/quarantine=2；四类边均
  numerator=denominator=1。报告无 raw chunk/source/path/token/session/
  exception；`decision_runtime_effect=none`，不改既有 runtime policy 或
  `memory_recovery_report.v1`，不新增 Console UI。
- contract hashes：config
  `8fd7a30f2b3a1bba5d79421396eaebeacb5d5569f3e7fcd49edc99066d93410c`，
  collection
  `5287d368cb2410ec360687dbfb158745b4469aaea169f8479d47279a1afd25ea`，
  connector
  `aded67fca85ecda2fd4ba8c022e93cc695cc6307b1f23ee214cde2b1d0ff1af4`。
- exact direct CLI 与 `bash demo/scripts/52_qdrant_rag_recovery_eval.sh` 均为
  offline gate；script52 独立通过且未加入 `run_checks.sh`。状态机覆盖
  copy/verify exact hash/conditional delete/absence、pending/retry/failed、
  write/delete postcommit ambiguity、replacement ownership、
  `approve_restore`/`confirm_delete` 与 idempotency。限制为单 connector/executor
  same-process locking；无 distributed transaction/lock、Cloud、multi-backend
  或 cross-process recovery；executor tombstone 为 bounded-lifetime in-memory。
- archive preliminary audit：349 entries、16 groups、91 unique required files、
  92 memberships，Qdrant group 7/7；missing/forbidden/unsafe/duplicate 均 0。
  config/report pair intentional；owned namespace、Qdrant lock/SQLite/state、
  `.env*`、credentials/link/special/private temp rejected。无 unrelated churn，
  未创建或修改 stash。
- preliminary full unittest 为 1007 tests，唯一两项失败是 archive/audit 的
  stale checksum；`run_checks.sh` 同样在 Unit tests phase 因这两项退出 1，未
  进入 demo/18，也未执行 network scripts 43/46/48。最终 handoff 后刷新
  package/audit/checksum，再记录 clean-copy、full suite 与 checksum 结果；
  archive SHA 只以 `dist/SHA256SUMS` 为准，不写入 archive 自身。

### Post-review final-state `run_checks.sh` authoritative result

- 在本次 handoff/dist 记录提交前的 pre-handoff source commit `33af7b9` 上
  完整重跑 `bash run_checks.sh`：Unit phase 为
  `Ran 1013 tests in 228.303s`、`OK`。此前 stale checksum 失败仅是
  intermediate，不能作为最终状态结论。
- runner 随后执行 offline demos，进入并完成 script 18 的 sections 1/2，
  在 `demo/scripts/18_judge_showcase.sh` section 3
  `setup wizard product loop and report export` 因
  `urllib.error.HTTPError: HTTP Error 503: Service Unavailable` 早停；整体
  exit=1，不能声称 run_checks pass。
- 未到达 scripts 43/46/48，未执行 public-network script；没有读取
  `.env.live-mcp` 或 `.env.hosted-mcp`。
- runner 产生的 19 个 unrelated tracked replay/report paths 已用显式
  pathspec 保存至新 stash
  `stash@{0}: qdrant-post-review-run-checks-generated-report-churn`；旧
  stash 均未应用、删除或修改；feature handoff/dist/Qdrant reports
  未进入 stash。
- script52 独立 offline gate 已通过。handoff 更新后已完成 final
  package/audit/checksum、focused docs/demo 59 tests、clean-copy 与 script52；
  archive counts/zero issues 保持不变，`dist/SHA256SUMS` 为唯一权威。

### Post-review recovery commitments 与规模边界

- committed report 仍为 `qdrant_rag_recovery_eval.v1`、`status=passed`、
  13/13 cases、4/4 edges、5 node commitments，最终 active=5/quarantine=2；
  ingest/retrieval/quarantine/retry/restore/delete/idempotency 与三类 poisoning
  statistics 均保持不变。
- recovery edge 明确绑定 retrieval point hash 等于 `RecoveryResult` point
  hash。hijack 使用 independent query；intended 与 hijack controls 均为真实
  ingested control commitments，并非 self-query。retrieval/recovery/control
  commitments 使用 canonical data，可独立 recompute。
- `QdrantLocalConnector.retrieve` 当前为 count then query，再对 query 应用小
  limit。该行为适合 fixed local benchmark 且不影响 correctness；large
  collection 可能产生 performance/memory amplification。production 需要
  bounded backend query 与明确 tie policy，本提交不作 scale/SLA claim。

### Enterprise Gateway Productization Phase 1

- Store boundary、factory、PostgreSQL schema、connection primitives 和 domain
  parity 已完成；SQLite 仍是默认 backend，PostgreSQL 必须显式配置。
- Task 6 真实 PostgreSQL 并发与重启测试连续三轮通过；完整 PostgreSQL
  Store contract 5/5 通过。
- Task 7 parity demo 已通过 Docker Compose isolated PostgreSQL service 验证，
  报告为 `reports/postgres-store-parity.json`。报告不记录 DSN、密码、endpoint
  query 或 policy 内容。
- Phase 1 不代表完整 Gateway/Control Plane/Worker Compose 产品栈；该栈属于
  Phase 2。生产 PostgreSQL 仍需独立备份、恢复验证、secret mount 和升级回滚
  流程。

### Enterprise Gateway Productization Phase 2 Progress

- Added service entrypoints: `gateway`, `console` as Control Plane, and
  signal-safe `worker` scheduler boundary.
- Added non-root Docker image, private Compose network, PostgreSQL secret mount,
  optional Qdrant profile, named volumes, and TLS reverse proxy.
- Compose image build and static security boundary tests passed; evidence is in
  `reports/phase2-compose-build.json`.
- Remaining product work: real Worker job handlers, TLS certificate provisioning
  automation, backup/restore workflow, end-to-end service restart tests, and
  capacity/fault-injection qualification.

### Enterprise Gateway Productization Phase 3 Progress

- Added durable Worker jobs with idempotency, atomic claim, lease, heartbeat,
  retry, dead-letter, and expired-lease recovery on SQLite and PostgreSQL.
- Added SOC delivery, Qdrant reconciliation, retention, evidence, and backup
  handler boundaries with runtime secret injection and bounded errors.
- SQLite fault/restart tests and real PostgreSQL contract/restart tests passed;
  evidence is in `reports/phase3-worker-qualification.json`.
- Production backup restore, real endpoint fault injection, capacity/SLO testing,
  and customer replay remain qualification work and are not claimed here.

### Enterprise Gateway Productization Phase 4 Progress

- Added bounded metrics, structured JSON log redaction, correlation hashes,
  private Prometheus output, and deterministic SLO/alert evaluation.
- Observability qualification tests passed; evidence is in
  `reports/phase4-observability-qualification.json`.
- No capacity, production latency, OpenTelemetry collector, or fault-injection
  claim is made until deployment-specific qualification is executed.

### Enterprise Gateway Productization Phase 5 Progress

- Added verified backup manifests, SHA-256 integrity checks, atomic restore, and
  rollback snapshots.
- Added migration downgrade rejection and backup/migrate/replace/health/rollback
  orchestration.
- Recovery qualification tests passed; evidence is in
  `reports/phase5-recovery-qualification.json`.
- Real deployment backup restoration, service replacement, and disaster-recovery
  timing remain environment-specific release gates.

### Enterprise Gateway Productization Phase 6 Progress

- Phase 6 qualification is `passed` and `release_ready=true` for the isolated
  Compose TLS Gateway environment. The formal 50-session, 200-RPS, 120-second
  warm-up and 900-second measurement evidence is
  `reports/gateway-capacity.json`.
- A later isolated requalification with a scaled real test MCP backend is
  recorded separately in `reports/gateway-capacity-requalification-scaled.json`;
  its clean 120-second preflight and post-run outbox drain evidence are retained
  beside it. The new private proxy stop/start path is covered by
  `reports/phase6-scaled-mcp-backend-proxy-fault-injection.json`. This does not
  change `production_claimed=false`.
- Fault, offline security, recovery, replay, and usability groups are recorded
  as passed in `reports/phase6-qualification-status.json`.
- This is not a general production claim: the same report records
  `production_claimed=false`, and changed image/host/dependency/configuration
  scopes require requalification.

## 2026-09-25 Current Handoff

### Current product positioning

- TraceGuard-MCP is a real-time Agent/MCP security detection and governance
  system. It evaluates tool calls before delegation and returns `allow`,
  `ask_user`, or `block` decisions.
- Detection coverage includes direct and indirect prompt injection, malicious
  tool descriptions, privilege violations, sensitive data access/exfiltration,
  memory poisoning, provenance drift, and transport/session failures.
- The existing Web Console is served by `traceguard/server.py` and already
  exposes sessions, approvals, policy inspection, policy simulation, MCP
  server management, scenario coverage, memory recovery, traces, and audit
  data.

### Completed in this work cycle

- Added deterministic synthetic upload-guard qualification planning and
  execution reporting. The report explicitly sets
  `production_qualification=false`.
- Added release consistency checks, bounded health supervisor, Prometheus /
  Blackbox / Alertmanager templates, and Compose gateway smoke coverage.
- Fixed duplicate qualification-file inclusion in `package_submission.sh`.
- Fixed qualification aggregation when cgroup `memory.failcnt` is unavailable.
- Fixed qualification CLI output for executed, flattened result rows.
- Fixed `scripts/compose_gateway_smoke.sh` commands containing stray `+`
  arguments.
- Rebuilt the submission archive, audit sidecar, and `dist/SHA256SUMS`.

### Verification status

- Docker dependency environment full suite: `1413` tests, with the prior
  environment-only failures removed after running with a valid `HOME` and
  user mapping.
- The final archive reproducibility test passes in a clean copy.
- Qualification and release focused tests: `6/6` passed.
- Compose gateway smoke: passed; all three gateways report healthy.
- Release consistency: passed; fixture and metrics scenario count is `116`.
- Submission archive audit and SHA-256 verification: passed.
- Python compilation and shell syntax checks: passed.

### Known limits

- Synthetic qualification requires the host Docker CLI and project Python
  dependencies. It cannot run from an application container without nested
  Docker support.
- Synthetic qualification is an offline workload envelope and does not create
  a production traffic, P95, memory-limit, concurrency, restart, or cgroup
  calibration claim.
- Real scraper/edge-peer 200/403 authorization tests, external health probes,
  production Alertmanager routing, and production identity distribution remain
  environment-specific work.

### Next priority: competition UI

- The next feature priority is a polished demo-oriented Console experience,
  not a new detection engine.
- Recommended first screen: real-time posture cards for risk, allow/confirm/
  block counts, active sessions, gateway health, and recent incidents.
- Add a clear attack timeline showing source, detection, tool call, policy
  match, taint/provenance, and final decision.
- Add a guided demo mode for prompt injection blocking, approval flow,
  sensitive-data exfiltration blocking, and memory poisoning recovery.
- Complete visual acceptance at desktop and narrow widths, including loading,
  empty, error, permission-denied, and degraded-backend states.

### Working commands

```bash
export TRACEGUARD_GATEWAY_CREDENTIALS_FILE=/tmp/traceguard-secrets/gateway.json
export TRACEGUARD_POSTGRES_PASSWORD_FILE=/tmp/traceguard-secrets/postgres_password
export TRACEGUARD_AUDIT_POSTGRES_PASSWORD_FILE=/tmp/traceguard-secrets/audit_postgres_password
export TRACEGUARD_MCP_BACKEND_ENDPOINT=http://mcp-backend-proxy:8089/mcp
export TRACEGUARD_AUTH_BOOTSTRAP_USERNAME=admin
export TRACEGUARD_AUTH_BOOTSTRAP_PASSWORD='traceguard-local-admin'

bash scripts/compose_gateway_smoke.sh
python scripts/check_release_consistency.py
(cd dist && sha256sum -c SHA256SUMS)
```
