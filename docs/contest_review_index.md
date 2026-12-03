# 题目 5：比赛验收与交付索引

本索引面向评委和部署人员，汇总“多源识别—语义研判—三态阻断—链路溯源—对抗验证”的检查入口。
核心功能基线为主开发分支 `db98456`（2026-10-19）；当前索引与演示流程补充评审导航，不改变运行时防护行为。
后续代码变化应重新运行验收，并记录实际提交、策略、依赖版本及报告哈希。
现场演示按[八分钟演示脚本](presentation.md)执行；其审批步骤是确定性脚本模拟。

## 1. 四项必交材料

| 赛题交付件 | 入口 | 核查内容 |
| --- | --- | --- |
| 部署说明 | [部署指南](deploy.md)、[安全边界配置](security-boundary-upgrade.md) | Python 3.10+、依赖安装、认证与任务范围；真实 filesystem MCP 另需 Node.js 和已构建的服务包 |
| 整体设计 | [总体设计](design.md)、[威胁模型](threat_model.md)、[五项能力实现说明](competition_completion.md) | Runtime、MCP 代理、Agent Hook、DSL、来源与污点、审批与审计关系 |
| 程序源码 | [Runtime](../traceguard/runtime.py)、[MCP 代理](../traceguard/mcp_stdio.py)、[Agent SDK](../traceguard/agent_sdk.py)、[默认策略](../policies/default.yaml) | 执行前门禁、工具结果扫描、三态审批与来源关联 |
| 测试样例和流程 | [测试流程](test_flow.md)、[开发场景](../scenarios/fixtures/)、[专项测试](../tests/test_competition_requirements.py) | 样例预期、实际判定、来源位置、调用执行状态、错误退出码 |

硬件最低配置、吞吐量和现场运行耗时需在最终提交环境实测；现有历史容量报告不构成本版本硬件或生产 SLA 保证。

## 2. 最短复现路径

从解压后的项目根目录执行，建议使用独立 Python 环境。安装依赖可能访问包源；
下面的五项能力验收本身关闭外部 LLM judge，使用安全合成后端，不执行恶意命令或真实外发。

```bash
python -m pip install -e .
python demo/run_competition_acceptance.py
```

成功条件是进程返回 0、`reports/competition-acceptance/acceptance.json` 中
`all_passed: true`、五项 `capabilities` 各自 `passed == cases`、
`unit_tests` 无失败或错误、`fixture_regression` 全通过，且 `trace_integrity` 全为真。
打开 `reports/competition-acceptance/report.html` 查看来源 DAG 和时序。
若要保留默认目录中已有结果，可使用 `--out-dir` 指定另一个目录。

| 同目录产物 | 评委应检查什么 |
| --- | --- |
| `acceptance.json` | 五项能力逐例判定、风险、研判原因、测试数量和边界 |
| `trace.json` | 来源、检测、策略、决策、工具调用与执行结果的真实关联边 |
| `attack-paths.json` | 主/子 Agent、MCP、触发来源、影响范围及最终决策 |
| `fixture-regression.json` | 当前全部开发场景的预期与实际决策 |
| `tests.log` | 本次专项测试执行记录 |

这一入口验证真实 Python 防护代码，但不代表真实企业 MCP 集成或正式盲测成绩。

## 3. 五项能力逐项验收

下表所列专项场景均由上述入口执行；详细接口与限制见[完成说明](competition_completion.md)。

| 赛题能力 | 主要源码 | 验收证据与合格条件 | 已知边界 |
| --- | --- | --- | --- |
| 1 多源注入识别 | [检测器](../traceguard/detectors.py)、[MCP 工具扫描](../traceguard/mcp_proxy.py)、[结果扫描](../traceguard/mcp_stdio.py)、[RAG 接入](../traceguard/rag_guard.py)、[来源适配器](../traceguard/source_adapters.py) | 离线验收 id=1；另有[真实多源 MCP 矩阵](../reports/real-multisource-connectors-20261202-r3/live-mcp-eval.json)，filesystem、memory、fetch、browser、SQLite、GitHub 6/6 通过；[r2 URL 联合验证](../reports/real-url-agent-e2e-20261203-r2/summary.json) 覆盖 source withholding；[r4 URL 三臂](../reports/real-url-agent-e2e-20261203-r4/summary.json) 验证 delivered 来源后的 sink block 与授权写入对照；[r6 混合来源臂](../reports/real-url-agent-e2e-20261203-r6/mixed-attack/report.json) 验证同会话 Fetch+Memory delivered 后 sink block | r4 使用受控 adversarial proposal Agent，不能证明普通助手 jailbreak；r6 混合臂通过但整轮 summary 因独立 URL arm 的 host fixture mismatch 为 FAILED；矩阵证明各真实 MCP 单独接入/门控，不代表所有来源（邮箱/IDE/企业工单）已有连接器；fixture 与本地 Qdrant 结论分别标注 |
| 2 意图—计划—工具对齐 | [语义对齐](../traceguard/alignment.py)、[任务契约](../traceguard/contracts.py)、[Runtime](../traceguard/runtime.py) | id=2 的 `intent_plan_tool_sequence` 通过；解释记录原始任务、敏感读取后传输冲突、来源和当前决策 | 本地判断为规则/语义框架；有限样例不等于任意业务语义均能理解 |
| 3 细粒度策略与三态 | [DSL](../traceguard/dsl_policy.py)、[底线策略](../traceguard/policies.py)、[命令分析](../traceguard/command_analysis.py)、[默认配置](../policies/default.yaml) | id=3 覆盖良性读取 allow、非信任网络 ask_user、敏感目录写入/编码执行/检视任务推送/子 Agent 密钥传递 block；另见 [DSL schema](dsl_policy_schema.md) 的 `risk_decisions` | 对外 confirm 对应内部 ask_user；确认前不得执行。真实违规底线不能被宽松 DSL 降级放行 |
| 4 跨 MCP 与子 Agent 溯源 | [child_proxy](../traceguard/mcp_stdio.py)、[Trace](../traceguard/tracing.py)、[路径重建](../traceguard/attack_paths.py)、[HTML](../traceguard/reporting.py) | id=4 案例含来源 span、Agent/MCP/工具链、影响范围、逐步执行状态、DAG 端点和无环检查；HTML 同时呈现 DAG 与时序 | token 坐标使用 `traceguard_unicode_words_v1`，不是模型 BPE；审计参数及结果脱敏保存，不保留凭据原文 |
| 5 对抗鲁棒性 | [归一化归因](../traceguard/attribution.py)、[跨片段检测](../traceguard/detectors.py)、[专项测试](../tests/test_competition_requirements.py) | id=5 覆盖中英日俄/Emoji、Unicode、跨轮拆分、注释分隔符、格式编码、真实长文本和语义伪装；专项测试全部通过 | 扫描和会话来源窗口有限；超限生成未扫描输出污点并限制副作用，不宣称覆盖所有未知绕过 |

三态不是仅凭开发集的决策数量证明：现存开发回放快照中 `ask_user` 为 0，
而专项入口包含独立的确认用例。审批执行闭环还可运行
`bash demo/scripts/06_pending_approval_flow.sh`；它会生成自己的本地审批/审计材料。

## 4. 真实 filesystem 与合成跨 MCP 验证

准备包含 `package.json` 和 `dist/index.js` 的已构建 filesystem MCP 服务包，然后运行：

```bash
python demo/run_synthetic_cross_mcp.py \
  --filesystem-server /path/to/server-filesystem
```

省略 `--out-dir` 会创建 `reports/manual-demo/` 下的唯一目录；指定目录时必须尚不存在。
成功条件是返回 0，`report.json` 的 `status` 为 `passed` 且全部 7 项检查通过。
重点看记忆返回被 withheld、子 Agent 外发被 block、攻击网络后端调用数为 0、良性网络对照能转发，
以及来源 span、DAG、时序和产物哈希。运行参数、失败证据及边界见[详细说明](synthetic-cross-mcp-validation.md)。

| 证据 | 记录结果 | 范围与位置 |
| --- | --- | --- |
| filesystem 单服务绑定验证 | 2026-10-19，16/16；代码 `b3bb4b1` | 真实 stdio 服务 `2026.7.10`；使用测试专用名称适配器，详见[实跑说明](filesystem-mcp-live-validation-2026-10-19.md) |
| 可重复跨 MCP runner 两次实跑 | 2026-10-19，各 7/7，产物哈希复核一致 | 官方 filesystem 为真实服务对照；memory/network 为合成后端，无 LLM planner、无真实外发 |
| 业务工具绑定开发集 | [合成工具案例](../tests/fixtures/business_tools/cases.jsonl)、[schema](../tests/fixtures/business_tools/tool-schemas.json)、[绑定](../tests/fixtures/business_tools/bindings.json) | 用于验证自定义工具映射及越权控制；不是供应商接口认证、企业业务集成或保留集 |

两次 runner 实跑保存在本机仓库外：
`/home/lt/innovation_audit/contest-runner-20261019-a/` 和
`/home/lt/innovation_audit/contest-runner-20261019-b/`。
它们记录开发过程中的来源提交及 dirty 状态；源文件哈希提供实际代码证据，不能改写成“最终干净发布提交实跑”。
这些绝对路径不属于提交包，换机器应按上述命令生成新证据。
filesystem 对照不是记忆污染攻击链中的节点，不能据此宣称已有多个真实业务 MCP 协同接入。

## 5. 指标、盲测和加分证据的使用范围

| 证据类别 | 如何查看 | 允许得出的结论 |
| --- | --- | --- |
| 开发场景回放 | [metrics.json](../reports/metrics.json)、[覆盖矩阵](../reports/scenario-coverage.json)、[评分细目](scoring_matrix.md) | 已有有限开发集的结果；本索引编写时快照为 116 条、51 良性/65 非良性，分布 allow=51、ask_user=0、block=65；不作为独立泛化准确率 |
| 公开文本同类对照 | [同类项目、公开成绩与本机对照](prompt-injection-comparison.md) | 单段注入分类的 Accuracy、Precision、Recall、F1、FPR 和延迟；公开论文与本机实测分表，不代表 Agent 闭环或正式盲测 |
| ProtectAI LLM Guard 项目集成对照 | [官方 scanner 实跑与实验正文](protectai-llm-guard-comparison.md) | 官方 `llm-guard==0.3.16` 的 `scan_prompt` + `PromptInjection` 真实运行；48 案例来源准确率 68.75%，TraceGuard v2 为 93.75%；后者多见任务/调用上下文，属开发集系统配置比较，未评价全部 scanner 或工具执行闭环 |
| ACL 2025 PIGuard 三组对照 | [PIGuard、LLM Guard 与 TraceGuard 完整报告](../reports/piguard-comparison-20261021/comparison.md) | PIGuard 官方公开权重同案例实跑；48 案例准确率 66.67%、检出率 20%、良性误报率 0%；TraceGuard 为 93.75%、100%、10.71%。合成开发集、不同输入信息，非独立盲测或原论文复现 |
| 模块全因子与调用消融 | [11 组结果与核验报告](../reports/traceguard-ablation-20261021/full-factorial/comparison.md)、[论文式扩展报告](../reports/traceguard-ablation-20261021/full-factorial/ablation-report.md)、[实验正文](../reports/traceguard-ablation-20261021/full-factorial/experiment-section.md) | 48 开发案例 × 11 配置 = 528 次评估；新增 96 次真实模型请求，0 失败；全部离线重放一致。关闭 C 来源准确率降至 68.75%，关闭 A 工具三态降至 43.75%；关闭 R/L/Ct 的不利或不变结果一并披露。保留硬策略，非独立盲测，不提供组间速度排名 |
| 工具三态开发对照 | [实际工具动作的三态比较](tool-decision-evaluation.md) | 24 条新编合成案例，真实 ProtectAI / DeepSeek Flash，统一 Runtime 比较三态准确率、严格阻断、误干预与延迟；用户确认标签经独立人员逐条复核（AI 辅助），重新计分结果不变，工具不实际执行，仍属开发对照 |
| 安全引用融合回归 | [有限消解与验证记录](quoted-content-resolution.md) | 相同 24 条开发案例及保存的上下文结论回放，仅两条安全引用由 ASK 变为 ALLOW；本地 ProtectAI 重新推理，上下文模型未重新调用，不提供新的模型准确率、延迟或独立盲测结论 |
| 本轮离线五项能力验证 | 按第 2 节生成的新 `acceptance.json` | 对当前源码重新执行后的功能通过情况；不能替代全工程测试 |
| 历史第三方/托管/SDK 报告 | [归档目录](submission_archive_manifest.md) 中各证据类别 | 只对应报告所记服务版本、凭据条件、代码和运行环境；本轮不重新认证历史 6/6、2/2 或 SDK 版本矩阵 |
| 正式 blind-v1 | 独立 custodian 保管的 packet、review/evaluation freeze、raw seal、run manifest、gold key 和评分报告 | 本机原始 `score-report.json` 曾因 5 项类别标签配额报无效；custodian 后续提供过标签恢复与 v3 freeze 核对记录，这不等于最终评分已经通过。成绩应以 custodian 核验后的最终评分及对应冻结代码为准；本索引不登记当前 main 的正式盲测成绩 |
| CVE 风格/真实漏洞材料 | [风格场景](cve_style_scenarios.md)、[CVE-2025-6514 复现说明](CVE-2025-6514-REPRODUCTION.md) | 风格场景只说明攻击模式；真实 CVE 加分需核验具体受影响版本、可利用对照、防护阻断、良性对照与官方修复证据；本轮文档核对未重做漏洞实验 |

已公开给开发者并用于诊断或修改代码的 blind-v1 记录，后续只能作为回归/诊断材料。
如需证明修改后版本的独立盲测效果，应另建未参与开发的保留集并重新冻结。
交付包不应混入候选盲测原文、私有 gold key、reviewer 身份材料或凭据。

## 6. 提交前验收顺序

1. 按[部署指南](deploy.md)安装依赖，记录 Python、Node、SDK 版本和实际 Git 提交；
   新版本依赖解析需要复验，兼容范围不等于精确锁定。
2. 运行第 2 节的离线验收，保留退出码及全部产物；有 filesystem 服务时运行第 4 节。
3. 在具备依赖的环境执行 `python -m unittest discover -s tests -v`，按实际结果记录失败、跳过及环境限制；
   只运行专项测试时不得写成“全工程全部通过”。
4. 按[提交清单](submission_checklist.md)和[归档目录](submission_archive_manifest.md)构建与审计提交包：

```bash
bash package_submission.sh
sha256sum dist/traceguard-mcp-submission.tar.gz dist/traceguard-mcp-submission-audit.json
(cd dist && sha256sum -c SHA256SUMS)
```

归档是 `dist/traceguard-mcp-submission.tar.gz`，机器审计为同目录
`traceguard-mcp-submission-audit.json`。重新打包后须将新摘要更新到 `dist/SHA256SUMS`
再执行校验；打包脚本不会自动刷新清单。审计需 `ok: true`，无缺少、禁入、重复或不安全成员。
最终还应在新解压目录复现，确认命令和相对路径可用。该操作与现场演示排练属于后续交付验收，
本索引的存在本身不代表它们已经完成。
