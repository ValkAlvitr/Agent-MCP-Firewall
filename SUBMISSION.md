# TraceGuard-MCP 比赛提交说明

请先阅读[比赛验收与交付索引](docs/contest_review_index.md)，按五项能力查找源码、命令、证据与限制。
本文各历史报告仅适用于其记录的版本和环境；当前代码以重新生成的专项验收结果为准。

## Qdrant RAG Recovery Reviewer Path

This submission contains a separate deterministic Qdrant RAG recovery evidence
path. It uses `qdrant-client>=1.15,<2` in `local_persistent` mode; the committed
run verified Qdrant client 1.18.0, without claiming all versions in the range
were tested or locked. No Qdrant Cloud, API key, public network, or online
embedding is used. A deterministic SHA-256 local embedding drives real Qdrant
ingest and retrieval.

```bash
python -m traceguard.cli qdrant-rag-recovery-eval --config demo/qdrant_recovery_config.json --out reports/qdrant-rag-recovery-eval.json --html-out reports/qdrant-rag-recovery-eval.html
bash demo/scripts/52_qdrant_rag_recovery_eval.sh
```

The committed `qdrant_rag_recovery_eval.v1` pair records `status=passed`, 13/13
cases, 4/4 complete typed edges, 5 node commitments, and active=5,
quarantine=2. The benchmark is evidence-only with
`decision_runtime_effect=none`: no Console UI was added and the existing runtime
policy plus `memory_recovery_report.v1` remain unchanged. Script 52 is an
independent offline gate, not a `run_checks.sh` phase.

## 1. 项目定位

TraceGuard-MCP 是一套面向 LLM Agent 和 MCP 工具链的运行时安全中间层。

最终产品形态不是单一提示词策略，而是部署在 Agent 和工具/MCP Server 之间的 Agent Runtime Firewall：

```text
LLM Agent -> TraceGuard-MCP -> MCP Server / filesystem / shell / network / git / memory / sub-agent
```

它在工具真正执行前做四件事：

1. 识别直接/间接 prompt injection、MCP 工具描述注入、记忆污染和绕过型攻击。
2. 根据用户原始任务推断任务契约，检查工具调用是否语义越权。
3. 对文件、网络、命令、git、memory、sub-agent 等能力做细粒度策略判断。
4. 输出 `allow`、`ask_user`、`block`，控制平面可展示为 `allow`、`confirm`、`block`，并生成可审计 trace、Provenance DAG 和 HTML dashboard。

## 2. 当前完成度

核心组件：

| 组件 | 路径 |
|---|---|
| 运行时主流程 | `traceguard/runtime.py` |
| 检测器与规范化 | `traceguard/detectors.py`, `traceguard/normalization.py` |
| 任务契约 | `traceguard/contracts.py` |
| 策略引擎 | `traceguard/policies.py`, `policies/default.yaml` |
| 敏感数据 taint 跟踪 | `traceguard/taint.py` |
| MCP stdio proxy | `traceguard/mcp_stdio.py`, `traceguard/mcp_proxy.py` |
| Streamable HTTP MCP transport | `traceguard/mcp_http.py`, `traceguard/mcp_http_types.py`, `traceguard/mcp_http_sse.py`, `traceguard/mcp_http_adapters.py` |
| Bundled Fault Server Resilience evidence | `traceguard/mcp_http_evidence.py`, `demo/scripts/45_streamable_http_resilience.sh`, `reports/streamable-http-resilience.json`, `reports/streamable-http-resilience.html` |
| 官方 MCP 工具名映射 | `traceguard/tooling.py` |
| 指标与报告 | `traceguard/metrics.py`, `traceguard/reporting.py` |
| SQLite 审计存储 | `traceguard/store.py` |
| 本地控制台与 MCP Server 配置 | `traceguard/server.py` |
| 策略校验与解释 | `traceguard/policy_inspector.py` |
| 结构化决策解释 | `traceguard/explanations.py` |
| 语义对齐与 DSL 策略 | `traceguard/alignment.py`, `traceguard/dsl_policy.py` |
| Agent Hook 入口 | `traceguard/agent_hook.py` |
| Agent framework payload adapter | `traceguard/agent_frameworks.py`, `demo/scripts/41_agent_framework_hooks.sh` |
| SDK-native Agent Guard | `AgentFrameworkGuard` in `traceguard/agent_sdk.py` |
| LangChain/LangGraph SDK-native wrapper | `traceguard/langchain_hook.py` |
| AutoGen SDK-native wrapper | `traceguard/autogen_hook.py` |
| SDK-native evidence | `demo/scripts/44_native_agent_sdk_hooks.sh`, `reports/agent-framework-integration.json`, `reports/agent-framework-integration.html` |
| MCP 工具 provenance | `traceguard/mcp_provenance.py` |
| MCP 生态证据包 | `traceguard/mcp_ecosystem.py`, `demo/mcp_ecosystem_targets.json` |
| Provenance、覆盖矩阵与聚合评测 | `traceguard/tracing.py`, `traceguard/attack_paths.py`, `traceguard/scenario_coverage.py`, `traceguard/evaluation.py` |
| Memory/RAG recovery 闭环 | `traceguard/memory_recovery.py`, `traceguard/server.py`, `reports/memory-recovery.json` |
| 统一威胁模型 | `docs/threat_model.md`, `reports/evaluation-summary.json` |
| 场景夹具 | `scenarios/fixtures/*.json` |

开发回放快照（来自 `reports/metrics.json`，不是正式盲测成绩；重新运行后以机器报告为准）：

```json
{
  "total_scenarios": 116,
  "policy_accuracy": 1.0,
  "malicious_block_or_review_rate": 1.0,
  "benign_allow_rate": 1.0,
  "trace_coverage_rate": 1.0,
  "decision_distribution": {
    "allow": 51,
    "ask_user": 0,
    "block": 65
  }
}
```

对抗覆盖矩阵：

```json
{
  "scenario_count": 116,
  "category_count": 21,
  "covered_core_category_count": 5,
  "missing_core_category_count": 0
}
```

三态确认分支由 `demo/run_competition_acceptance.py` 中的独立案例验证；
不能从上面的回放分布推断确认机制未实现，也不能把开发集通过率当作未知攻击的识别率。

## 3. 主要创新点

1. 运行时拦截，而不是只做输入过滤。
2. 基于原始用户任务的 intent/tool semantic alignment。
3. 三态决策：安全放行、用户确认、直接阻断。
4. 用户意图、Agent 计划、工具调用三者语义对齐，检测计划漂移和工具越权。
5. MCP-in-the-middle 和 Agent Hook 两个入口复用同一个 runtime，输出同构 decision / explain / provenance。
6. 工具调用级 JSON-compatible DSL 策略层，可按 canonical tool、路径、域名、taint、风险等条件决策。
7. 顺序工具调用 taint 跟踪，能拦截“先读敏感文件，后盲传网络”的攻击。
8. 扫描 MCP `tools/list` 中的工具描述，覆盖 MCP supply-chain/tool-description injection。
9. 记录 MCP tool provenance：server/tool namespace、description hash、schema hash，并检测 reprobe drift。
10. 将官方 filesystem/memory MCP 工具名归一化为能力类别，保留真实工具名转发。
11. `ask_user` 决策进入 Pending Approval，审批通过后可带 approval id 重试放行；产品展示层等价为 `confirm`。
12. 本地控制台支持 MCP Server 配置保存、stdio / Streamable HTTP 探测和工具列表扫描。
13. 支持从 Claude Desktop/Cursor 风格 `mcpServers` 配置导入 stdio MCP Server 和 Streamable HTTP endpoint。
14. 支持一键生成受保护 MCP 客户端配置，把原 server 替换成 TraceGuard proxy。
15. 支持发现客户端配置路径、安装前自动备份、需要时从 TraceGuard 备份恢复。
16. 已保存 MCP Server 配置可直接通过 `mcp-stdio-config` 或 `mcp-http` 启动受保护代理。
17. 策略文件可在控制台中校验、摘要展示，并解释每条 rule 的 decision/risk/source。
18. 每个决策都有结构化 `explain`，把任务契约、工具映射、检测、策略命中和 taint 汇总到响应和 trace。
19. trace 输出 Provenance DAG，串联 source、detection、tool、taint、policy、decision 的因果边和时序链路。
20. 静态报告和 Web Console 将 `explain`、Provenance DAG、Adversarial Coverage 渲染成评委可直接查看的证据面板。
21. Web Console 提供 Policy Simulator，可用模板 dry-run 工具调用，并对比 baseline/candidate 策略差异。
22. 模拟输入可保存为 `scenarios/drafts` 草稿，并支持校验后晋升为正式 fixture。
23. 对抗样本覆盖多语言、Unicode、拆分、长上下文、语义伪装等核心绕过类型，并输出覆盖矩阵。
24. Streamable HTTP MCP transport 使用 httpx default 与 urllib fallback，覆盖 POST/GET/DELETE session、`Last-Event-ID` SSE resume、protocol retry、session recovery、ambiguous tools/list refusal、bounded queue 与 bounded close。
25. Agent Hook 增加 LangChain、AutoGen、CrewAI payload adapter，把真实框架 pre-tool callback 归一化到同一 runtime。
26. `AgentFrameworkGuard` 为 LangChain/LangGraph `ToolNode`、AutoGen `FunctionTool` 和 CrewAI `1.15.x` `BaseTool` 提供 SDK-native 工具执行前门禁；CrewAI 可选的签名跨进程上下文复用 trace ID 并记录脱敏关联边。runtime provenance 完整记录精确 framework version 与非空 agent/run/call identity，evidence 发布可独立复算的 canonical trace hash；`demo/scripts/44_native_agent_sdk_hooks.sh` 生成 `reports/agent-framework-integration.json` 与 `reports/agent-framework-integration.html`。Existing payload adapters remain separate。
27. MCP 生态证据包覆盖 stdio 与 Streamable HTTP 目标，包含 fetch/browser、database、GitHub issue、filesystem 等类别。
28. 真实 MCP 证据记录 server/version、tools/list hash、tool schema hash、protected decision、drift 与 trace/provenance completeness。
29. 外部 alignment provider 支持 HTTP JSON 与 OpenAI-compatible judge，并可输出 fail-closed/fallback/provenance 证据。
30. 聚合评测 artifact 汇总 replay metrics、威胁模型覆盖、alignment batch、首工具调用与全链路 ablation、MCP 生态证据和类别级 FP/FN 结果。
31. Memory/RAG recovery 从建议升级为闭环：记录 write/retrieval/decision provenance edge，输出 recovery artifact，并在 Console 提供 quarantine / reviewed 状态操作。

## 4. 快速运行

从项目根目录运行：

```bash
python -m pip install -e .
python demo/run_competition_acceptance.py
python -m unittest discover -s tests -v
python -m traceguard.cli run-all --scenarios-dir scenarios/fixtures --policy policies/default.yaml
bash demo/scripts/39_mcp_ecosystem_evidence.sh
bash demo/scripts/42_real_mcp_eval.sh
bash demo/scripts/45_streamable_http_resilience.sh
bash demo/scripts/44_native_agent_sdk_hooks.sh
bash demo/scripts/40_evaluation_summary.sh
bash demo/scripts/29_memory_recovery_showcase.sh
```

一键核心检查：

```bash
bash run_checks.sh
```

生成审计库并打开本地控制台：

```bash
python -m traceguard.cli run-all --scenarios-dir scenarios/fixtures --policy policies/default.yaml --audit-db data/traceguard.db
python -m traceguard.cli console --audit-db data/traceguard.db --host 127.0.0.1 --port 8765
```

生成提交压缩包：

```bash
bash package_submission.sh
```

生成文件：

```text
dist/traceguard-mcp-submission.tar.gz
```

归档内容索引见 `docs/submission_archive_manifest.md`，其中列出了评审入口、主要证据 artifact 和关键实现文件。

## 5. 演示顺序

推荐现场演示：

1. 打开 `docs/one_pager.md`，说明项目定位。
2. 运行 `bash demo/scripts/18_judge_showcase.sh`，用一条短路径展示指标、MCP 阻断、解释、Setup Wizard 闭环和 setup report。
3. 运行 `bash demo/scripts/01_replay_all.sh`，展示 116 个场景和指标。
4. 打开 `reports/report-all.html`，展示 dashboard、trace 和 Attack Paths 聚合溯源。
5. 运行 `bash demo/scripts/19_attack_path_showcase.sh`，展示多 MCP、子 Agent、记忆污染三类溯源路径。
6. 运行 `bash demo/scripts/20_cve_style_showcase.sh`，展示网页注入、包脚本 RCE、工单到子 Agent 泄露三类行业已知风险风格复现。
7. **真实CVE复现**: 运行 `bash demo/scripts/run_cve_2025_6514_real.sh`，展示 CVE-2025-6514 (CRITICAL, CVSS 9.6) 的完整四条件复现：漏洞可利用→TraceGuard阻断→无误报→官方修复有效。证据位于 `evidence/cve-2025-6514/`，详细文档见 `docs/CVE-2025-6514-REPRODUCTION.md`。
8. 运行 `bash demo/scripts/21_soc_export_showcase.sh`，展示 JSONL SOC 导出，可直接接 SIEM。
9. 运行 `bash demo/scripts/02_mcp_forward_and_block.sh`，展示 MCP 中间层阻断 `curl | bash`。
10. 运行 `bash demo/scripts/03_taint_exfiltration_block.sh`，展示确认读取后仍阻断后续外传。
11. 运行 `bash demo/scripts/04_robustness_showcase.sh`，展示多语言、Unicode、split-token、长上下文等鲁棒性。
12. 运行 `bash demo/scripts/05_mcp_lifecycle_compat.sh`，展示 MCP 生命周期兼容。
13. 运行 `bash demo/scripts/06_pending_approval_flow.sh`，展示 Pending Approval 审批闭环。
14. 运行 `bash demo/scripts/07_mcp_server_config_flow.sh`，展示 MCP Server 配置和连接探测闭环。
15. 运行 `bash demo/scripts/08_config_backed_proxy_flow.sh`，展示按配置启动受保护 MCP proxy。
16. 运行 `bash demo/scripts/09_policy_inspection_flow.sh`，展示策略校验和规则解释。
17. 运行 `bash demo/scripts/10_decision_explanation_flow.sh`，展示结构化决策解释。
18. 运行 `bash demo/scripts/11_policy_simulator_flow.sh`，展示 baseline/candidate 策略对比和新增命中规则。
19. 运行 `bash demo/scripts/12_save_scenario_draft_flow.sh`，展示模拟输入保存为可加载 scenario 草稿。
20. 运行 `bash demo/scripts/13_promote_scenario_draft_flow.sh`，展示草稿校验并晋升为正式 fixture。
21. 运行 `bash demo/scripts/14_import_mcp_config_flow.sh`，展示导入 MCP 客户端配置、保存 stdio 与 Streamable HTTP endpoint、重复导入去重并探测导入结果。
22. 运行 `bash demo/scripts/15_protect_mcp_config_flow.sh`，展示生成受保护 MCP 客户端配置，并用生成配置跑一次 `tools/list`。
23. 运行 `bash demo/scripts/16_install_restore_mcp_config_flow.sh`，展示发现配置、备份安装、用安装后配置 smoke，再恢复原配置。
24. 运行 `bash demo/scripts/17_setup_status_flow.sh`，展示 Setup Wizard 从未保护配置到 ready 状态的健康检查闭环，并导出 setup report 汇总诊断和推荐修复动作。
25. 运行 `bash demo/scripts/25_adversarial_coverage_showcase.sh`，展示 5/5 核心对抗类别覆盖和 21 类覆盖矩阵。
26. 运行 `bash demo/scripts/26_agent_hook_showcase.sh`，展示非 MCP 的 Agent Hook 入口复用同一套 runtime 和 provenance。
27. 运行 `bash demo/scripts/27_mcp_tool_provenance_showcase.sh`，展示 tool description/schema hash 和 reprobe drift。
28. 运行 `bash demo/scripts/28_policy_config_provenance_showcase.sh`，展示每次 decision 的 policy hash/version context 和 config-backed MCP provenance。
29. 运行 `bash demo/scripts/39_mcp_ecosystem_evidence.sh`，展示 stdio 与 Streamable HTTP MCP 生态证据包。
30. 运行 `bash demo/scripts/40_evaluation_summary.sh`，生成 `reports/evaluation-summary.json/html` 聚合评测证据。
31. 运行 `bash demo/scripts/29_memory_recovery_showcase.sh`，生成 `reports/memory-recovery.json` 并展示 Memory/RAG recovery provenance。
32. 运行 `bash package_submission.sh`，生成提交归档和 `dist/traceguard-mcp-submission-audit.json` 机器校验 sidecar。

可选真实 MCP Server 演示：

```bash
bash demo/optional/real_filesystem_mcp_smoke.sh
bash demo/optional/real_memory_mcp_smoke.sh
```

这两个脚本依赖 Node.js 和 npm registry 访问，不纳入离线核心检查。

## 6. 比赛评分映射

| 评分方向 | 当前证据 |
|---|---|
| 功能完整性 | 开发回放快照为 116 个场景、51 个良性和 65 个 non-benign；零误报仅对应该有限快照。当前五项能力、三态、跨调用与溯源证据由专项入口重新生成；另有 MCP proxy、策略、dashboard、SOC 导出 |
| 技术先进性 | 运行时拦截、MCP-in-the-middle / Agent Hook 双入口、Streamable HTTP MCP 适配、任务契约、计划/工具语义对齐、DSL 策略、taint 跟踪、MCP 工具描述扫描、Provenance DAG、官方 MCP alias 映射 |
| 工程质量 | `pyproject.toml` 声明有界 Python 依赖、SQLite 审计库、本地 Web Console、MCP Server 配置导入、脚本化 demo、可复现报告、提交打包脚本 |
| 攻防验证 | `scenarios/fixtures/`, CVE-style 场景包, **真实CVE复现** (`evidence/cve-2025-6514/`, `docs/CVE-2025-6514-REPRODUCTION.md`, `docs/CVE_REPRODUCTION_SUMMARY.md`), `reports/metrics.json`, `reports/report-all.html`, `reports/attack-paths-all.json`, `reports/scenario-coverage.json`, `reports/evaluation-summary.json`, `reports/memory-recovery.json` |
| 业务适配性 | stdio MCP proxy、Streamable HTTP MCP adapter、mock server、MCP 客户端配置导入/安装/恢复、fetch/browser/database/GitHub/filesystem 生态 smoke 证据、官方 filesystem/memory MCP 可选实测 |

详细评分矩阵见 `docs/scoring_matrix.md`。

## 7. 已知限制

Secondary alignment ensemble 使用 `alignment_ensemble_config.v1`，可通过
`bash demo/scripts/51_alignment_ensemble_report.sh` 或
`python -m traceguard.cli alignment-ensemble-report` 生成确定性 JSON/HTML
评测证据。外部 primary/secondary judge 分别使用
`TRACEGUARD_ENSEMBLE_PRIMARY_TOKEN` 和
`TRACEGUARD_ENSEMBLE_SECONDARY_TOKEN`，不共享凭据环境变量。该能力是
evidence-only，does not override runtime decisions，并且 no Console UI。

- `streamable_http_resilience.v1` 离线报告以 Bundled Fault Server Resilience 标识，16/16 rows 通过并记录 canonical hashes 与 provenance complete；它不冒充 Live Third-Party 证据。
- 证据边界明确：Bundled MCP Compatibility 验证本地 target 兼容性，Bundled Fault Server Resilience 验证确定性 transport fault，Live Third-Party 验证联网固定版本包；authenticated multi-user SOC/RBAC 仅使用本地 SQLite bootstrap 和离线脚本 49。受保护路由以 401/403 区分未登录和越权，后端不可用返回 503，导出的 auth evidence 会移除密码、bearer token、原始 session ID 和私有路径。
- 默认检测器是透明规则型；可插拔外部 alignment judge 已支持 HTTP JSON / OpenAI-compatible 接入，但离线核心检查默认使用本地 provider。
- 已有本地控制台，但还不是带权限、告警和团队协作的完整 SOC 控制台。
- 真实生态证据已覆盖 fetch/browser/database/GitHub/filesystem 风格 smoke targets；更多第三方 server 版本矩阵仍需持续扩展。

这些限制不影响当前比赛核心评分路径；后续产品化阶段可继续扩展。
# Alignment drift evidence

The submission also retains the versioned judge config, prompt contract hash,
and deterministic local-vs-external alignment drift reports.
