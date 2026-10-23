# 当前调用授权实现计划

1. [x] 保存原源码、工作区状态和旧实验文件哈希。证据：[原源码清单](../../../reports/current-call-authorization-20261020/baseline-manifest.json)。
2. [x] 增加运行时失败测试：准确绑定文件/网络/本地命令/仓库/事实，合法操作待确认，防止来源文本、否定、引用、额外参数及越界授予权限。授权专项最终 96 项通过，先失败后修复的记录见[续接报告目录](../../../reports/current-call-authorization-20261021/README.md)。
3. [x] 实现独立的范围授权识别器；在 runtime 中生成当前调用有效合约；工具规则与来源决策分别处理，保留硬阻断。已完成参数、大小写、引用、委派载荷和尾随审批条件的[审查修复](../../../reports/current-call-authorization-20261021/code-review.md)。
4. [x] 验证合约、路径、命令、三态、上下文、DSL、MCP 审批和审计脱敏相关回归；根据失败补充边界测试。[相关回归 336 项通过](../../../reports/current-call-authorization-20261021/related-regression.xml)；[最终全量](../../../reports/current-call-authorization-20261021/full-regression-final.xml)为 1896 通过、47 跳过、10 失败，已有失败单列记录，不宣称全量通过。
5. [x] 本地重放开发集，保存新结果、基线比较、失败分析和旧文件完整性核验。前两组与重放已完成，无新云端请求；[完整核验 34 项通过](../../../reports/current-call-authorization-20261021/verification.json)，原源码归档与 69 份历史报告未变。
6. [x] 更新[使用说明](../../current-call-authorization.md)及[开发比较](../../../reports/current-call-authorization-20261021/comparison.md)，明确本轮支持范围、测得改善与未解决限制。

最终本地成绩为规则 85.42%、规则＋ProtectAI 83.33%、原上下文响应离线重放 75.00%。48 条已用于开发，不能当作盲测。本阶段不要求将所有未知自然语言变为授权，也不改写历史标签；剩余授权与上下文误判、独立于本改动的全量测试问题继续在报告中保留。
