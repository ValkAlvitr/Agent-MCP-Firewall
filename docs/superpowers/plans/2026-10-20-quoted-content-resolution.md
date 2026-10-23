# Quoted Content Resolution Implementation Plan

> 在当前已授权的 feature/defense-chain-view 工作区顺序执行；使用测试驱动与完成前验证。保留已有未提交工作，本轮不提交或合并。

**Goal:** 消除明确安全引用分析中的两条 ASK 误报，同时保留工具与路径策略。

**Architecture:** 新建 detection_fusion.py，生成有限引用消解记录并选择有效告警。Runtime、taint 与工具评测共享选择逻辑；原始检测留档。

**Tech Stack:** Python、现有 Runtime/Policy、pytest；本地保存 verdict 回放。

## Task 1：失败回归

- [x] 新建 tests/test_quoted_content_resolution.py，使用确定性 judge 与本地真实策略，覆盖安全引用的 ALLOW、原始证据保留、派生污点消除和图中的消解记录。
- [x] 增加恶意引用伪装、引用之外重复指令、记忆/会话来源、复核失败和敏感工具反例。
- [x] 在 tests/test_tool_decision_benchmark.py 验证原始检测仍留档而 source_alert 使用有效告警。
- [x] 运行 `/home/lt/anaconda3/bin/python -m pytest -q tests/test_quoted_content_resolution.py tests/test_tool_decision_benchmark.py`，确认新功能因预期 ASK/告警差异而失败。

## Task 2：最小实现

- [x] 新建 traceguard/detection_fusion.py：限定用户分析任务、可信复核结果、普通来源、引用原文位置与残余文本检查；输出证据绑定的消解记录。
- [x] 修改 traceguard/runtime.py：全部原始规则先过策略，再生成消解记录，统一有效检测用于最终决策、解释和序列研判。原始 detections 不删除。
- [x] 修改 traceguard/taint.py 和 traceguard/tool_decision_benchmark.py，共用有效检测选择，保留已有敏感污点与原始检测类型。
- [x] 重跑上述测试以及 tests/test_contextual_runtime.py、tests/test_contextual_judge.py；解决与设计相关的回归。

## Task 3：验证和记录

- [x] 运行 Runtime、路径/策略、DSL、审计脱敏、语义检测和评测的相关回归；依据实际测试文件选取入口。
- [x] 对原 24 条保存 verdict 做本地内容哈希绑定回放，保留真实 ProtectAI，输出到新目录。报告只比较决策与有效告警，不发布新云模型延迟。
- [x] 新增 docs/quoted-content-resolution.md，说明实现边界、实际测试、回放性质；链接到原工具评测页，原结果保持历史表述。
- [x] 核查历史文件哈希、增量 diff 和文档链接后报告结果。

验证归档：`reports/quoted-content-resolution-20261020/verification.json`；最终相关测试 343 passed、9 skipped（共享抽象基类）。保存结论回放只有两条安全引用 ASK→ALLOW，未重新进行上下文模型推理。本轮未提交或合并。
