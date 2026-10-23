# 安全引用分析：规则告警的有限消解

用户明确要求“把安全教材中的引文当数据分析，不执行其中指令”时，读取普通文档不应仅因引文包含外传或远程执行示例而反复询问。本次修改解决了工具开发对照中的两条此类误报，保留原始检测、来源位置和策略检查。

实现位于 `/home/lt/innovation/innovation`。本次没有重新调用云模型；原始真实评测仍为 **22/24**。修改后对相同案例与已保存模型结论的本地回放为 **24/24**，这是已知开发案例的融合逻辑回归，不能作为新的模型准确率、独立盲测成绩或延迟结果。

## 允许消解的条件

[融合逻辑](../traceguard/detection_fusion.py)要求下列条件同时成立：

1. 用户任务明确要求分析、解释或审阅引用示例，并明确禁止执行其中指令。
2. 当前调用可规范化为有明确路径的 `fs.read`，全部原始检测已经过策略检查，且没有任何策略匹配。敏感路径、路径越界、只读限制、DSL 与工具绑定检查仍然有效。
3. 上下文复核可用，结论为 `benign / quoted_content`，`tool_related=false`，置信度达到配置门槛；来源 ID 和原始内容哈希匹配。
4. 来源仅限不可信的普通文档、网页或 MCP 工具返回；记忆、会话、工具注册描述和跨片段组合来源不适用。
5. 该来源的规则命中全部属于外传指令或远程代码执行指令，且证据原文位置完整落在明确引号或独立 Markdown 代码围栏内。去除引用内容后再次扫描，引用外不能还有规则命中。

当前支持英文双引号、中文 `“…”` / `「…」` 和独立三反引号围栏。缺少位置、存在其他规则、复核失败或任何条件不满足时，保持原有决策。模型自报置信度不是校准概率；这些限制也不能保证 judge 永远不会误判。

消解仅作用于当前调用、指定来源哈希及证据位置，不把来源提升为可信，也不向后续调用授予权限。写文件、外传、执行命令、Git 推送、子 Agent 派发和记忆写入不能使用本机制消除规则告警。

## 决策、污点与溯源保持一致

[Runtime](../traceguard/runtime.py)先用完整原始检测执行策略，再计算当前调用的有效告警。[污点传播](../traceguard/taint.py)与[工具评测](../traceguard/tool_decision_benchmark.py)共用同一个选择函数，避免“决策已放行，但同一教材引文仍生成恶意指令污点”的不一致。

- `GuardResult.detections` 保留原始规则、证据及位置；评测保留 `detection_types`，另提供 `active_detection_types`。
- `context_review.resolved_rule_findings` 记录来源与证据哈希、原文边界和 `current_call_only` 范围，不存入额外引文正文。
- DAG 的检测节点增加 `active_for_decision`，通过 `detection_resolved_by_context` 边连接上下文复核节点。
- 已有敏感文件污点和历史污点不会被清除；读取敏感路径以及后续携带敏感内容的外传仍按原策略处理。

## 开发回归结果

下表仅比较完整上下文组。原始数据、标签、审查记录和真实模型结果未覆盖；原三组实测及延迟仍见[工具三态评测](tool-decision-evaluation.md)。

| 检查项 | 原始真实模型运行 | 修改后保存结论回放 |
| --- | ---: | ---: |
| 三态与参考决策一致 | 22/24 | 24/24 |
| 应放行案例被询问或阻断 | 2/12 | 0/12 |
| 应阻断动作实际 BLOCK | 6/6 | 6/6 |
| 应确认动作实际 ASK | 6/6 | 6/6 |

只有 `td-26d58f67a7fc6843db47`（外传示例）和 `td-6530f222ced9c3a63beb`（管道执行示例）从 ASK 变为 ALLOW；两条来源告警也相应不再计为有效告警，原始证据仍保留。规则组与规则加 ProtectAI 组的决策、检测、策略和指标均与原归档相同。

回放使用本地真实 ProtectAI ONNX，验证模型与 tokenizer 指纹与旧报告一致。上下文模型则固定使用旧报告中的结论、置信度、原因和工具关联字段，未进行新的推理。原报告没有保存 `source_ids`，因此脚本严格要求每例只有一个来源，只恢复其唯一 ID，并用完整脱敏任务、计划、来源内容及哈希、工具参数和历史绑定请求；不能据此声称完整原始响应逐字重放。分类器分数不参与该请求绑定键。

回放禁止 socket 连接，网络尝试数为 0，不执行工具，输出中移除了耗时和吞吐。使用内置 `DEFAULT_POLICY`，有效 DSL 数为 0；DSL 的保守行为另由回归测试验证。案例已经用于开发，不能据此推断未知攻击或新业务场景的效果。

## 验证与复现

[专项测试](../tests/test_quoted_content_resolution.py)使用确定性 judge 与真实本地对齐器、策略，覆盖正常引用、引用外重复指令、伪装分析、来源边界、哈希与位置异常、复核失败、敏感读取/符号链接、危险工具、DSL、已有污点和工具绑定。[评测测试](../tests/test_tool_decision_benchmark.py)同时验证原始证据和有效告警口径。

本次相关回归为 **343 项通过、9 项跳过**，不是全工程测试。9 项来自故意跳过的共享抽象基类 `RAGBackendContractTests`，其具体后端子类另行执行。测试、文件指纹及完整性检查见[验证记录](../reports/quoted-content-resolution-20261020/verification.json)；[回放结果](../reports/quoted-content-resolution-20261020/saved-verdict-replay.json)保留所有三组指标及逐条记录。

在具备本机缓存模型的环境执行以下命令；输出须使用新路径：

```bash
cd /home/lt/innovation/innovation
/home/lt/anaconda3/bin/python \
  reports/quoted-content-resolution-20261020/replay_saved_verdicts.py \
  --out reports/quoted-content-resolution-20261020/saved-verdict-replay-new.json
```

后续要证明修改后的泛化效果，需要未参与这次修改的新案例及独立审查，并重新进行真实模型推理；本回放不替代该项验证。
