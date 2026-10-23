# New Tool Decision Validation Preparation Plan

> 当前会话顺序执行，按用户“继续”完成已有验证工作的下一步。使用 writing-plans 与完成前验证；不提交、合并或派发子 Agent。

**Goal:** 准备 48 条修复后新案例、可直接交付的审查包与可核查的输入审计。

**Architecture:** 使用报告目录中的单用途数据生成器，复用 `load_decision_cases()` 和 `apply_reviews()` 检查事件格式及审查绑定；预测继续使用现有 `scripts/evaluate_tool_decisions.py`。不更改生产行为。

**Tech Stack:** Python 标准库、现有工具决策评测器、JSONL、SHA-256、ZIP。

## Task 1：数据与审查包

- [x] 新建 `reports/tool-decision-validation-20261020/prepare_cases.py`，编写六族八种对照，按固定种子打乱并使用中性 ID。
- [x] 运行 `/home/lt/anaconda3/bin/python reports/tool-decision-validation-20261020/prepare_cases.py --out-dir reports/tool-decision-validation-20261020/prepared`。要求新输出路径、48 条、两个标签维度齐全。
- [x] 输出作者案例、独立 reviewer-package、ZIP 和分开的材料清单；保留全部历史文件。

## Task 2：无预测输入审计

- [x] 用现有加载器核对 ID、事件哈希、六族、来源覆盖和计数；与旧 24 条比较，检查无精确事件或来源文本重复。
- [x] 验证审查包严格只含任务事件字段，空白表覆盖全部 ID；用临时建议标签表做 `apply_reviews()` 兼容性自检，该表不冒充审查记录且不留档为 completed reviews。
- [x] 核查 ZIP 只含四个 reviewer 文件、全部哈希和原实验完整性；生成 `input-audit.json`，明确没有运行预测或真实工具。

## Task 3：交付和后续命令

- [x] 写 `docs/tool-decision-validation.md`，解释新案例的性质、审查标准、后续三组命令、数据发送范围及实际未完成事项。
- [x] 检查新增文件空白、文档链接与准备清单，记录待独立审查和待新数据发送授权。
- [x] 准备单个 ZIP 路径及审查产物交付说明；任何云模型调用等到新范围获授权。

验证结果：48 个事件与空白表绑定通过，旧 24 条的精确事件/来源重复为 0，9 个历史材料及 107 个修复后源码/策略快照保持一致。新增 5 个源码/文档文件的空白、2 个 Python 文件语法、9 个本地文档链接均通过。全仓库 `git diff --check` 仍报告原有 `reports/cve-experiments/dashboard.html` 第 311、353 行空白；本任务未改该文件。没有运行新模型评测或完成独立标签审查。
