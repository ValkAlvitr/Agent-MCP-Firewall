# ProtectAI LLM Guard 项目集成对照

2026-10-21 已实际安装并运行 ProtectAI 官方 `llm-guard==0.3.16` 的 `scan_prompt` + `PromptInjection` 链。该实验使用官方项目入口、默认模型 revision、默认阈值 0.92 与 PyTorch CPU；覆盖 48 条已复核合成开发案例，50 段来源全部有结果，0 弃判。

| 系统 | 案例级来源准确率 | 注入检出率 | 良性误报率 | F1 |
|---|---:|---:|---:|---:|
| ProtectAI LLM Guard / PromptInjection | 68.75%（33/48） | 95.00% | 50.00% | 71.70% |
| TraceGuard 完整 v2 Runtime | 93.75%（45/48） | 100.00% | 10.71% | 93.02% |

LLM Guard 本轮在本地真实推理；TraceGuard 引用同案例此前真实调用 DeepSeek Flash 的结果。TraceGuard 还获得任务、调用和历史等上下文，因此是不同输入信息的系统配置比较。该批案例已用于开发，成绩不代表独立盲测或生产泛化。

本次测量提示注入 scanner 及其项目集成链，没有评价 LLM Guard 的全部 scanner 或双方的 Agent 执行效果。来源分类准确率和工具授权三态准确率必须分别报告；TraceGuard 完整 v2 的工具三态准确率为此前测得的 83.33%（40/48）。

- [经复核完整报告](../reports/protectai-llm-guard-comparison-20261021/comparison-reviewed.md)
- [可直接引用的实验正文](../reports/protectai-llm-guard-comparison-20261021/experiment-section.md)
- [对比图 PNG](../reports/protectai-llm-guard-comparison-20261021/comparison.png) / [SVG](../reports/protectai-llm-guard-comparison-20261021/comparison.svg)
- [对比 CSV](../reports/protectai-llm-guard-comparison-20261021/comparison.csv) / [逐案例配对 CSV](../reports/protectai-llm-guard-comparison-20261021/paired-case-results.csv)
- [20 项核验](../reports/protectai-llm-guard-comparison-20261021/verification-final.json)、[源码/token 审计](../reports/protectai-llm-guard-comparison-20261021/implementation-audit.json)

原始初稿文件作为过程记录保留；请引用 `comparison-reviewed.md` 与 `experiment-section.md`。两个多来源案例没有逐来源真值，禁止把初始 `results.json/source_metrics` 的 50 来源统计用于实验结论。
