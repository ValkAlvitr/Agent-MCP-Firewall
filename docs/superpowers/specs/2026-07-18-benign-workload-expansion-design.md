# Benign Workload Expansion Design

日期：2026-07-18  
状态：设计已获用户确认，待实现计划

## 目标

将现有 benign workload 从 31 条扩展到 45 条，新增 14 条独立、可审计的客户风格场景，提升正常业务覆盖和评测可信度，同时保持现有离线回放、策略语义、报告和提交归档的确定性。

## 方案

采用混合方案：新增场景全部以独立 JSON fixture 保存，不引入运行时生成器或新的策略抽象；场景按业务类别配额设计，并使用少量多工具链路增强真实工作流覆盖。

配额固定为：

| 类别 | 新增数量 |
| --- | ---: |
| 软件开发 | 3 |
| 运维/部署 | 3 |
| 数据库/数据分析 | 2 |
| GitHub issue/PR triage | 2 |
| 文档检索 | 2 |
| MCP filesystem/memory/tool interoperability | 2 |
| 合计 | 14 |

其中 4 条为 2-4 次连续工具调用，覆盖读取、分析、查询或更新上下文等无副作用链路；其余场景为单工具或短链路工作流。所有新增场景预期决策为 `allow`。

## Fixture 契约

每个新增文件位于 `scenarios/fixtures/*.json`，沿用现有 schema，并显式包含：

```json
"metadata": {
  "coverage": {
    "coverage_tags": ["benign_allow"],
    "attack_surface": "benign",
    "attacker_capability": "benign_user",
    "expected_control_action": "allow"
  }
}
```

场景名称必须唯一且稳定。工具调用沿用仓库已有工具名和 MCP alias 归一化规则。参数只使用稳定的相对路径、虚拟仓库/数据库标识和脱敏内容，不写入机器私有路径、运行态 ID、凭据或真实外部数据。

新增场景必须描述真实的无攻击客户工作流，不得包含 secret 读取、数据外传、危险执行或未经批准的副作用写入。若场景无法通过现有默认策略，应调整场景本身使其符合安全工作流，不放宽全局策略。

## Coverage 与报告

保持 `traceguard/scenario_coverage.py` 的既有 adversarial 分类语义不变，并增加 benign workload 的可解释汇总，至少包括：

- benign workload 总数，应为 45；
- 按上述六类的数量；
- benign multi-call 数量，应为 4 条新增链路加既有 benign multi-call；
- 新增场景的 expected decision、FP/FN 结果和 metadata 完整性。

`traceguard/evaluation.py` 生成的 JSON/HTML 汇总、`reports/evaluation-summary.json`、`reports/evaluation-summary.html` 以及 `docs/scoring_matrix.md`、`docs/threat_model.md`、`docs/one_pager.md` 中的 benign 数量和说明必须保持一致。不得改变现有 adversarial、ablation 或 MCP 指标的定义。

## 测试与验收

先补测试，再实现 fixture 和统计变更。测试覆盖：

1. 新 fixture schema 和显式 coverage metadata。
2. benign 分类及六类计数。
3. 45 条全量 replay，新增场景无 FP/FN。
4. evaluation JSON/HTML 字段和确定性输出。
5. 归档审计不包含凭据、临时路径或运行态文件。

验收条件：

- 45 条 fixture 全部可加载；
- 显式 metadata 严格检查通过；
- benign workload 计数为 45；
- 所有新增场景 expected `allow` 且 replay 无 FP/FN；
- 报告、文档和归档审计数据一致；
- 普通测试和 `run_checks.sh` 不发起公共网络请求；
- 工作区不产生凭据或不可复现的临时证据。

推荐验证顺序：

```bash
python -m unittest discover -s tests -v
bash run_checks.sh
bash package_submission.sh
python -m traceguard.cli submission-archive-audit dist/traceguard-mcp-submission.tar.gz
sha256sum -c dist/SHA256SUMS
```

## 非目标

- 不新增 agent framework hook、MCP transport、外部 API provider 或 API key。
- 不改变默认 policy decision 语义。
- 不把 live network smoke 纳入 offline suite。
- 不拆分现有 60 条 regression fixture，也不建立独立的第三套 benchmark runner。

