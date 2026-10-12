# 审计脱敏完整回归

本次验证已完成，但全量测试不是全绿：唯一失败项是历史发布包与当前代码、报告的字节不一致。

- 完整测试：1,367 项，1,324 通过，1 失败，42 跳过，耗时 808.461 秒。
- 场景回放：116/116 符合预期；51 个正常场景全部放行，65 个恶意场景全部阻断。
- 误报率、漏报率均为 0；准确率、决策分布和溯源完整率与历史指标一致。这是固定 fixture 结果，不是独立盲测。
- 审批、Agent SDK、控制台、审计存储、HTTP 协议和本地 Qdrant 等已执行测试通过。
- 42 项跳过包含未配置 PostgreSQL/远程 Qdrant 的测试，以及不可直接执行的共享契约基类；详细原因见 test-results.json。
- 轨迹共 2,135 个节点、7,771 条边。9 条 memory_write_to_retrieval 边引用图外记忆写入，与历史结构一致；完整率指标不等于图闭合性。
- 新轨迹、攻击路径、覆盖矩阵、语义对齐报告的脱敏复查通过。

## 待处理

`test_clean_copy_reproduces_committed_archive_and_audit_bytes` 失败于压缩包字节比较。此次修复及历史报告清理改变了输入，dist 中历史发布包保持原样；发布阶段需重新构建并验证，不能将本次结果标为全量通过。

本地交替执行五轮 CPU 微基准：脱敏开启每场景中位 7.269 ms，临时绕过脱敏的诊断基线 0.965 ms，约 7.53 倍。绕过仅存在于内存 mock，未修改生产代码或输出未脱敏轨迹。该结果表明存在可测处理开销，不能作为生产吞吐量结论。历史延迟来自不同运行条件，未直接作性能退化判定。

本阶段没有运行 Docker Compose 生产验收或真实数据库集成服务，没有重建或发布 dist 包。

## 文件

- summary.json：结果摘要
- test-results.json / unittest-results.log：测试清单和跳过原因
- report.html / metrics.json / scenario-results.json：新场景回放
- metrics-comparison.json：历史功能指标比较
- redaction-overhead.json：CPU 对照诊断
- trace-integrity.json：图外引用说明
- environment.json / dependencies.txt：环境、源码指纹与依赖版本
- MANIFEST.json：本次结果文件哈希
