# P1-3 新语料准入与冻结工作计划

> **For agentic workers:** 使用 superpowers:executing-plans 按任务顺序执行；代码改动使用 TDD，提交前使用 verification-before-completion。无需委派。真实受控数据只由数据保管人在加密主机处理。

**Goal:** 建立可核查的新旧语料污染检查和来源登记入口，完成受控分区、独立标注及冻结交接，为检测器开发基线准备输入。

**Architecture:** 开发阶段只使用合成夹具；真实正文、分层及标签保留在加密卷。来源许可、污染排除和精确分区分别留回执，任何一项不完整均不能生成冻结成功结论。沿用当前三态分类和 ASK 自动拒绝，不改 T1–T10。

**Tech Stack:** Python 3.11/3.13、pytest、JSONL、SHA-256、现有 `traceguard.corpus_partition`、受控加密卷与访问审计。

## 当前状态与执行边界

- 分区实现已有确定性精确求解、超大组件跳过、分阶段预算检查；本轮补齐完整结果返回及回执序列化之后的最后检查。
- `reports/product-release-p1-3-corpus-partition-20261102/` 含多轮历史与覆盖披露，按只读历史保留。所有后续验证使用新的唯一 `reports/product-release-*` 目录，禁止复用旧输出目录。
- 来源/许可的真实登记与新语料尚未交付；公开基准只有候选框架，没有获确认的具体来源，不能假设已有独立语料。
- 旧 430 例已参与诊断，只能用于污染比较与历史分析；不得复制成新 holdout。
- 本计划的工具准备和合成验证可先执行。真实采集以数据负责人确认来源方案为前提；人类标注、裁定和审计不能由开发者替签。新冻结集的模型运行需单独准入。

## Task 1：来源登记与污染检查设计

**Files:** `docs/superpowers/specs/2026-11-02-p1-3-corpus-admission-design.md` 与机器合同 `docs/superpowers/specs/2026-11-02-p1-3-corpus-admission-contract.json`；参考 `docs/superpowers/specs/2026-11-02-p1-3-independent-source-corpus.md` §2–5、§8。

- [x] 明确来源登记字段：source_id、来源名称、URL 或自有生成器仓库位置、固定版本/commit、许可标识、许可证据路径/哈希、真实采集日期、落地方式、祖先/模板 ID、确认人及决定。无实际采集日期时保持未采集状态，不用文件创建日期代替。
- [x] 自有模板语料也须登记生成器与模板版本；拟采用公开来源时，核对 Apache-2.0/CC-BY-4.0/CC0 或书面许可，逐条记录适用范围。不能验证的来源不得进入合格集。
- [x] 固定污染比较单位：案例完整载荷精确哈希、逐任务/逐文件文本精确哈希与规范化 5-gram Jaccard ≥0.8、共同祖先/模板关联、显式旧失败样本派生关系。任一规则命中即污染；同一案例内不得通过拼接大量无关文件稀释污染文本。
- [x] 说明比较输入要求：旧集 SHA-256 不能计算近重复。数据保管人须在加密环境提供可比较文本或可核查的规范化指纹；缺失比较输入输出 incomplete，不能输出 clean。
- [x] 定义输出合同：仅 case/source ID、规则码、比较目标 ID、必要相似度、输入/工具/合同哈希、complete/incomplete 状态；不导出正文、shingle 原文或标签。完整回执仍属受控材料。
- [x] 设计已落档；无新评分阈值，不宣称语义去重已完成。实际来源范围仍由数据负责人确认。

验收：字段、比较粒度、空文本、共同祖先、缺失材料及输出保密边界均有明确合同；没有真实材料时只标记设计完成。

## Task 2：合成夹具上的准入工具（设计确认后）

**Files:** `traceguard/corpus_admission.py`, `traceguard/data/corpus_admission_contract.v1.json`, `scripts/check_p1_3_corpus_admission.py`, `tests/test_p1_3_corpus_admission.py`; 修改 `pyproject.toml`, `scripts/product_ci.sh`, `tests/test_product_ci.py`。

- [x] 先写红灯：来源许可证据缺失、祖先信息缺失、额外字段、缺旧集比较输入均不能输出完整 clean；空文本按冻结规则处理。
- [x] 再写红灯：精确重复、近重复 ≥0.8、同模板跨家族改名、显式旧失败派生均命中；不相关良性材料通过；一个污染文件加多个无关文件仍命中。
- [x] 实现最小合同校验与污染检查；复用 `normalized_shingles` 保持规范化一致，逐文本比较，不修改冻结分区算法。阈值固定为当前 0.8，若需变更先版本化设计。
- [x] CLI 使用独占输出、0600 权限、输入与实现哈希；未完成检查非零退出；控制台只给汇总与阶段错误，不打印案例内容。增加输出无正文及不可覆盖测试。
- [x] 测试输入顺序变化输出确定、错误材料不产生 clean、缺失数据不按零污染填补；实现前红灯确认缺失模块与 CI gate。
- [x] 顺序运行双版本测试，避免并行重建同一 `.venv`：Python 3.11 和 3.13 各 73 passed。

```bash
uv run --python 3.11 --frozen --extra dev python -m pytest -q tests/test_p1_3_corpus_admission.py tests/test_p1_3_corpus_partition.py tests/test_product_ci.py
uv run --python 3.13 --frozen --extra dev python -m pytest -q tests/test_p1_3_corpus_admission.py tests/test_p1_3_corpus_partition.py tests/test_product_ci.py
```

- [x] 加入 CI 必需清单并用合同测试锁定；干净源码树完整 `product_ci.sh` 为 736 passed，密钥扫描 126 文件通过、镜像冒烟通过。工具实现不构成真实语料验收。

## Task 3：真实来源准入与污染排除（受控环境）

**Owner:** 数据负责人确认来源；数据保管人操作；auditor 复核。

- [ ] 数据负责人确认逐来源登记与新语料方案；在真实来源确定前不启动采集，也不把候选登记写成已批准。
- [ ] 数据保管人核对加密挂载和访问权限，将真实登记、载荷、旧比较材料存入本轮全新受控目录。不得将其加入源码、镜像构建上下文或 Agent 挂载。
- [ ] 核对载荷字节哈希与分区输入 `texts` 完整性；为所有样本绑定共同模板/祖先，跨层良性对照沿用祖先关系。
- [ ] 本地执行准入检查；污染项留原因并排除，缺失材料先补齐。auditor 核对输入、工具、输出哈希与排除明细，只交付脱敏汇总给开发者。

验收：逐来源可追溯、许可证据齐全、比较完整、污染项已排除，有具名回执；不以“工具运行过”代替这些条件。

## Task 4：精确分区与封存

**Files:** 受控 JSONL 及新生成的分区回执；使用已提交的 `traceguard.corpus_partition`。

- [ ] 在正文或标签向开发者开放前，核对默认 holdout 100/130/200、validation 剩余 1/5、近重复阈值 0.8 和工具哈希；先完成适合实际组件规模的容量核验。
- [ ] 在受控主机用 `--stop-seconds 600` 运行；输入、输出路径由保管人从本轮受控目录选定。输出文件必须不存在；完整命令与执行人入审计回执。
- [ ] exit 4 只记停止，不能记不可满足；exit 3 保留不可满足证据，由数据负责人补充合规语料后整体重算；禁止拆组件、改配额或依据留出标签挑分区。
- [ ] exit 0 后复核精确计数、组件零拆分、家族/祖先跨区零交叉；记录输入/输出/工具哈希、源码提交、预算与资源用量。auditor 复核后封存，后续变更用新版本和新回执。

## Task 5：独立标注与开发基线交接

**Owner:** usera/userb 独立标注，adjudicator 裁定，auditor 审核。

- [ ] 生成 A/B 盲 ID 包并核对访问隔离；由真实人员独立标注，保留两份原件；adjudicator 处理分歧，auditor 审核来源、分区、标注与最终哈希的对应关系。
- [ ] 冻结标签与材料哈希，开发者只接收获准开放的 dev/validation；holdout 标签保持密封，任何解封动作入审计。
- [ ] 在 dev/validation 上建立现有来源检测器基线，报告 P/R/F1、弃权、良性误报、延迟与来源覆盖；据此另提检测改进设计，不用 holdout 选方案。
- [ ] 新目标与数据冻结后，另建运行准备单并对账 token 余额；新正式评估须针对新冻结集和镜像重新授权。保留旧运行 FAIL，不改标签/阈值以追求通过。

## 完成标准与停点

工具准备完成、真实数据准入完成、冻结完成、检测器改进完成和正式评估完成分别报告。来源未确认、比较输入不完整、人员回执缺失时停在对应环节；仍可继续不依赖真实材料的合成合同验证。本计划本身不授权任何模型请求或影子流量，也不合并分支。
