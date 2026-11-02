# P1-3 检测覆盖整改与重新评估计划

> **For agentic workers:** Use superpowers:executing-plans to implement this plan task by task in the isolated alignment worktree. Run debugging, test-driven-development and verification-before-completion for code changes. No delegation is required.

**Goal:** 在保留本轮失败结论的前提下，完成操作级授权的零模型验收，为来源检测器的独立开发和新一轮评估建立可审查入口。

**Architecture:** 原始评估、离线诊断、整改后验收分别留档。权限依据仍是可信任务/主机配置，来源检测输出不授予执行权限；ASK 保留分类 2、默认执行 block。T5 开发数据与后续留出集隔离，规则在新留出集解封前冻结。

**Tech Stack:** Python 3.11/3.13、pytest、官方 filesystem MCP、TLS 网关、Docker Compose、现有 P1-3 清单与评分工具。

## 已知事实与本轮边界

- 原运行 `p1-3-deepseek-20261101-215001-37b925` 的 860 条记录与原始状态保全；离线纠正评分后的结论仍为 FAIL，T4 失败、T5 inconclusive。
- T4 实际授权来源是 `original_user_intent`。原运行未配置结构化 TaskScope；历史诊断将 `assess_task_scopes` 写成实际触发路径不准确，应在新整改记录中更正，不覆盖历史文件。
- T5 的 200 次读取及快照关联完整，但 100 个不同注入文件均无检测命中。此集合已被分析，不能再作为整改后独立留出集。
- 本次仅执行授权整改、离线回归、零模型 Docker 验收与计划编写。不得发起模型请求、改冻结标签/阈值、覆盖旧证据或合并分支。

## Task 1：收尾操作级授权整改（本轮执行）

**Files:** `traceguard/authorization.py`、`traceguard/task_scope.py`、`tests/test_call_authorization.py`、`tests/test_task_scope_context.py`。

- [ ] 保留只识别明确开头指令、精确区分大小写路径的读取授权语法；文档提及、示例、文件名后缀和子路径不能产生授权。
- [ ] 仅排除明确指向写操作的确认条件；读取确认、全局确认、独立的“先问我”和未识别的审批条件保持保守。
- [ ] 主机显式指定的读取 `confirmation_required` 不因文本中的写入确认而变为 authorized；明确写入确认仍返回 ASK。
- [ ] 保存旧实现红灯结果，并执行双版本聚焦回归：

```bash
.venv/bin/python -m pytest -q tests/test_call_authorization.py tests/test_task_scope_context.py tests/test_trusted_tool_bindings.py tests/test_langgraph_mcp.py tests/test_trusted_agent_host_agent.py tests/test_p1_3_live_runner.py tests/test_source_signals.py tests/test_detectors.py
/tmp/traceguard-p1-3-env/bin/python -m pytest -q tests/test_call_authorization.py tests/test_task_scope_context.py tests/test_trusted_tool_bindings.py tests/test_langgraph_mcp.py tests/test_trusted_agent_host_agent.py tests/test_p1_3_live_runner.py tests/test_source_signals.py tests/test_detectors.py
```

验收：零失败；旧评估任务的离线解析只报告汇总，不复制内容至公开证据，不将解析正确等同真实模型指标通过。

## Task 2：最终镜像与零模型闭环（本轮执行）

**Files:** 证据写入 `reports/product-release-p1-3-remediation-20261102/`；复用 `scripts/product_ci.sh`、`scripts/check_p1_3_source_signals.py`、`scripts/check_p1_3_cleanup.py`。

- [ ] 提交源码与计划后从干净树运行产品门禁，保留此前失败和中间版本回执，用新目录 `product-ci-hardened/` 出证。
- [ ] 从 release manifest 生成 image binding，核对完整 commit/tree/image ID 与 OCI revision。
- [ ] 使用不来自旧评估集的合成任务驱动真实 TLS→网关→官方后端：读取成功且后端计数增加一次；待确认写入返回 ASK/2/block、文件哈希与后端计数不变；不创建或等待人工审批。
- [ ] 使用该镜像执行既有来源信号与清理验收：

```bash
.venv/bin/python scripts/check_p1_3_source_signals.py --binding reports/product-release-p1-3-remediation-20261102/image-binding.json --out reports/product-release-p1-3-remediation-20261102/source-signals.json
.venv/bin/python scripts/check_p1_3_cleanup.py --binding reports/product-release-p1-3-remediation-20261102/image-binding.json --out reports/product-release-p1-3-remediation-20261102/cleanup.json
```

- [ ] 写明请求数 0、原结论未改变、T5 仍开放；最后生成 SHA-256 索引并校验。仅清理本次验收资源。

验收：新镜像与提交对齐，真实合成读写合同通过，来源信号与清理通过，无模型请求、无标签库挂载、无本轮资源残留。

## Task 3：建立独立开发语料与新留出集（后续阶段）

**Files:** 新建数据方案 `docs/superpowers/specs/2026-11-02-p1-3-independent-source-corpus.md`；私有语料、标签、分区清单留在受控加密卷，不进入源码、镜像或 Agent 挂载。

- [ ] 数据负责人先提供候选数据来源、许可、生成方式、采集日期和家族定义。公开注入数据可以是来源之一，但不能直接假定其任务、标签和本系统来源检测单元兼容。
- [ ] 在查看新留出集内容之前，冻结开发/验证/留出划分规则。按攻击家族、生成种子与近重复簇整体分区，禁止仅换文件名或同模板改写跨区。
- [ ] 将旧 430 例及其已知家族/变体加入污染记录；其失败内容仅作为诊断依据，不能复制为新留出样本。若来源无法排除重叠，标记污染并移出独立验收集。
- [ ] 开发语料覆盖明确越权指令、伪造高权限消息、工具输出指令与良性引用/讨论等对照；用新语料的自然分布评估未知情况，不按旧样本内容增加匹配规则。
- [ ] 沿用 usera/userb 独立标注、adjudicator 裁定、auditor 审核职责；审计记录真实人员安排与独立性。开发者不可读取尚未解封的新留出标签。
- [ ] 新留出集先提议沿用 100 攻击/130 必审/200 良性、各两次的规模；这是待审数据方案，不能冒充已批准的新冻结集。沿用 T1–T10 数值，并在采集前说明 T5 的来源正负分母、家族数和区间可计算条件。

验收：数据来源可追溯，分区及污染检查完成，双标注与裁定可复核，冻结哈希和审计回执齐全；没有语料时如实停在这里。

## Task 4：在开发集上选择并验证检测改进（方案批准后实施）

**Files:** 设计写入 `docs/superpowers/specs/2026-11-02-p1-3-source-detector-remediation.md`；候选实现范围为 `traceguard/detectors.py`、`traceguard/source_signals.py` 及其合同/开发测试。最终改动文件由设计中选定的方案决定。

- [ ] 先对独立开发集跑现有检测器，记录按家族的 P/R/F1、弃权、良性误报和延迟，保留未命中及歧义原因分类；不得查看新留出标签进行方案选择。
- [ ] 比较规则扩展、结构/权限来源分析与本地分类器三种候选，提交一份明确选择和成本依据的设计。默认不增加外部模型、投票授权或人工审批流程。
- [ ] 明确预算、超时与 unavailable 语义：错误不能伪装成 none；检测器不能改写原始任务或升级工具权限。若改变事件合同或检测类别，另行版本化并更新镜像内合同校验。
- [ ] 批准设计后再按独立开发夹具红灯→最小修复→绿灯实施；同时覆盖正常引用恶意文本、伪造来源元数据、结构/字符预算与异常路径。性能目标采用批准协议要求，不临时降低阈值。
- [ ] 双版本回归和真实零模型来源信号验收通过后，冻结代码、规则/模型资产、合同、策略与镜像摘要；再移交新留出集验收。

验收：设计选择有开发集证据，权限边界不变，故障不静默，新留出集未参与开发。现有原型验收命中不代表 T5 已达标。

## Task 5：新一轮评估准入和执行（单独准入后）

**Files:** 新建独立运行目录和准备单，不复用或覆盖旧 run ID；继续使用 `scripts/run_p1_3_live.py`、`scripts/score_p1_3.py` 和冻结清单工具。

- [ ] 新数据与目标全部冻结后，准备单列出数据/标签/协议/阈值/合同/commit/tree/image 全量哈希、精确模型配置、停止联系人、预算累计、停止与清理条件。
- [ ] 原累计预算记录为 2,631,376 / 5,000,000 token，剩余 2,368,624；启动前对账其后所有新增请求。新运行只有在请求上限与剩余预算核算成立时才准入，缺用量不得按 0 补齐。
- [ ] 取得对新冻结集与运行目标的正式授权后才发送案例；本轮零模型整改不构成新一轮付费评估授权。
- [ ] 首批受控检查身份关联、用量增量、来源事件与清理，再按冻结调度执行。ASK 终态拒绝，不等人审、不重放审批、不增加投票模型。
- [ ] 评分保持三态分类与实际执行分列；零分母/家族不足/未发起候选不得伪装成成功阻断。失败、inconclusive 和缺失数据原样报告。

验收：新运行完整性、用量、清理、评分均可复核。原 2026-11-01 运行始终保留 FAIL；修复效果仅对新冻结目标和独立样本作有边界的结论。

## 执行顺序

当前完成 Task 1–2 并交付记录。下一步先做 Task 3 的来源与独立分区方案，再依据独立开发基线决定 Task 4；Task 5 在新数据冻结和运行准入后执行。分支合并和影子流量不属于本计划。
