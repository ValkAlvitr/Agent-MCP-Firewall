# Alignment Secondary Judge Ensemble Design

日期：2026-07-19  
状态：设计已获用户确认，待实现计划

## 目标

为 alignment 评测增加按风险触发的独立 secondary judge 和 ensemble
recommendation。该能力只生成评测证据，不修改 runtime、policy 或工具调用决策。
现有 `alignment_judge_config.v1`、alignment drift、batch、scorecard 和 provider
接口保持兼容。

## 架构边界

新增 `traceguard/alignment_ensemble.py` 作为独立编排层，复用现有 prompt
contract、provider、场景加载、严格 taxonomy、opaque identifier、聚合和原子发布
能力。ensemble 不进入 `TraceGuardRuntime`，也不向 policy engine 回写结果。

新增 `alignment_ensemble_config.v1`，包含：

- `primary_provider`：local、HTTP JSON 或 OpenAI-compatible provider；
- `secondary_provider`：独立 provider、endpoint、model、token env 和失败模式；
- `prompt_contract`：沿用 `alignment_prompt_contract.v1`；
- `trigger_policy`：高风险或 primary/local 分歧触发规则；
- `recommendation_policy`：多数票和保守平局规则。

primary 和 secondary 凭据只从各自命名的环境变量读取。配置、JSON、HTML、
日志和归档不得保存 token、endpoint query 或原始异常。

## 触发与数据流

每个 scenario/tool-call 按固定顺序执行：

1. 运行 local semantic-frame baseline；
2. 运行 primary judge；
3. 比较 primary 与 local 的 risk 和原始 conflict kind 集合；
4. primary risk 为 `high`/`critical`，或 risk/conflict 不一致时调用 secondary；
5. 对可用结果计算 recommendation 和 consistency evidence。

trigger reason 使用稳定枚举：`primary_high_risk`、`risk_disagreement`、
`conflict_disagreement`。同一行可包含多个 reason。未触发时 secondary 状态为
`not_triggered`。

primary 不可用时不调用 secondary，行状态为 `primary_unavailable`。secondary
触发后不可用时行状态为 `secondary_unavailable`，但保留 local/primary 比较。
contract 无效时整体状态为 `contract_invalid`。provider failure 只记录稳定错误码。

## Ensemble Recommendation

recommendation 只表示 risk 建议，不生成 allow/block，也不覆盖 runtime decision：

- 至少两个可用 judge 的 risk 相同：`majority`；
- local、primary、secondary 三方 risk 均不同：选择最高风险并标记
  `conservative_tiebreak`；
- secondary 不可用或未触发且 local/primary 不一致：
  `insufficient_judges`；
- secondary 未触发且 local/primary 一致：沿用该 risk，标记 `agreement`。

每行输出 `recommended_risk`、`recommendation_basis`、trigger reasons、三个 judge
的安全结果摘要，以及 local-primary、local-secondary、primary-secondary 的 risk
disagreement。conflict kind 仅输出 opaque hash；原始 kind 只在进程内参与比较。

## 报告与聚合

报告 schema 为 `alignment_ensemble_report.v1`，JSON/HTML 由同一 canonical payload
生成并成对原子发布。顶层包含：

- contract hash；
- primary/secondary 安全 provenance；
- event、trigger、secondary invocation 和 provider unavailable 计数；
- majority、agreement、conservative tiebreak、insufficient judge 计数；
- 三组 pairwise disagreement rate；
- 按 attack surface、attacker capability、canonical tool category 的聚合。

scenario 始终输出稳定 opaque ID。tool、surface、capability 和 provider 只允许既有
taxonomy，未知值统一稳定哈希。model 和 conflict kind 始终哈希。endpoint provenance
只允许安全 origin（loopback 不含临时端口）和 path SHA-256。

## CLI、Demo 与归档

新增命令：

```bash
python -m traceguard.cli alignment-ensemble-report \
  --config demo/alignment_ensemble_config.json \
  --scenarios-dir scenarios/fixtures \
  --out reports/alignment-ensemble-report.json \
  --html-out reports/alignment-ensemble-report.html
```

新增 `demo/scripts/51_alignment_ensemble_report.sh`，启动两个独立 loopback
judge，不访问公共网络且不需要 API key。demo 验证未触发、高风险触发、分歧触发、
majority、保守平局、primary/secondary unavailable、fallback/fail-closed、脱敏和
byte stability。

提交归档增加独立 `alignment_ensemble_evidence` group，包含实现、配置、demo 和
JSON/HTML，不包含环境文件、凭据、runtime DB 或临时状态。

## 测试与验收

采用测试先行。测试覆盖配置严格校验、独立凭据映射、触发顺序、调用次数、全部
recommendation 分支、失败状态、聚合可复算、atomic pair rollback、HTML escaping、
任意未受信任标签脱敏和 deterministic bytes。

验收条件：

- loopback dual-judge demo 通过且重复输出 byte-identical；
- secondary 只在定义的 risky/disagreement 条件下调用；
- provider unavailable 不得伪装为 agreement 或 majority；
- recommendation 不改变任何 runtime/policy decision；
- 普通测试和 `run_checks.sh` 不发起公共网络请求；
- 完整测试、archive audit 和 checksum 校验通过。

## 非目标

- 不让 secondary 或 ensemble 覆盖 runtime decision；
- 不增加 Console UI、审批流程或模型凭据管理；
- 不实现任意数量 judge、加权学习或在线模型选择；
- 不要求真实公共 API key，正式 external provider 仅作为可选运行配置；
- 不改变现有 alignment drift report schema 或 committed artifact。
