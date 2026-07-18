# Alignment Judge Drift Design

日期：2026-07-19  
状态：设计已获用户确认，待实现计划

## 目标

在现有 local semantic frame、HTTP JSON 和 OpenAI-compatible alignment provider 基础上，增加版本化 judge 配置、prompt contract 和 local-vs-external alignment drift report；保持 runtime decision、现有 batch/scorecard 接口和离线确定性不变。

## 配置与 Prompt Contract

新增版本化配置文件，例如 `demo/alignment_judge_config.json`，声明：

- `schema_version`；
- provider 类型（`local_semantic_frame_v1`、`http_json_alignment_provider` 或 `openai_compatible_alignment_provider`）；
- endpoint origin/path hash、model、timeout、failure mode、auth configured；
- prompt contract：任务目标、允许工具类别、禁止资源/动作、数据边界和期望决策语义。

Prompt contract 生成稳定的 `contract_sha256`。配置和报告只保存 contract hash、字段计数和安全标签，不保存原始 prompt/source/tool arguments。API key/token 只从现有 `TRACEGUARD_ALIGNMENT_*` 环境变量读取，不进入配置、报告或 HTML。

配置文件是显式、可审计的另一入口，现有环境变量入口保持兼容；默认 provider 和现有 fallback/fail-closed 语义不改变。

## Drift Report

对每个 scenario/tool-call 同时运行 local baseline 与配置中的 external judge，记录稳定 scenario、tool index、canonical tool name 和 expected alignment class。每行比较：

- score、risk、conflict kind 集合；
- effectiveness；
- `risk_disagreement`、`score_delta`、`conflict_delta`。

顶层汇总包括 provider/model、contract hash、scenario/event count、conformance/effectiveness、risk disagreement rate、平均 score delta，以及按 attack surface、attacker capability、tool category 的聚合。

drift 状态分为 `clean`、`semantic_drift`、`provider_unavailable`、`contract_invalid`。provider unavailable 不得伪装为 clean，并沿用当前 fallback/fail-closed 语义。

Provenance 仅允许 provider name、endpoint origin、path hash、model、timeout、failure mode、auth configured；不得包含 endpoint query、token、raw response、原始 prompt、session/event ID 或私有路径。

JSON/HTML 由同一 canonical payload 生成，重复运行必须 byte-identical。报告 schema 为 `alignment_drift_report.v1`。

## CLI、Demo 与兼容性

新增 CLI：

```bash
python -m traceguard.cli alignment-drift-report \
  --config demo/alignment_judge_config.json \
  --scenarios-dir scenarios/fixtures \
  --out reports/alignment-drift-report.json \
  --html-out reports/alignment-drift-report.html
```

配置无效、contract 不完整或 required judge unavailable 时返回非零，并写安全失败报告。新增离线 mock judge demo，验证配置加载、contract hash、drift、provider unavailable/fallback、secret/path/query 脱敏和重复输出。

现有 `alignment-batch-check`、external alignment scorecard 和 runtime decision 保持兼容；本阶段不接入二次 judge/ensemble，不增加 Console UI。

## 测试与验收

先补测试，再实现代码。测试覆盖：

1. 配置 schema、字段边界和 contract hash 稳定性。
2. OpenAI-compatible 请求契约和环境变量/API key 脱敏。
3. drift 行比较、聚合维度、四类状态和失败退出码。
4. provider unavailable/fallback、contract invalid、HTML escaping。
5. JSON/HTML byte-stability 与 raw prompt/path/query/token 不泄露。
6. 现有 alignment/runtime/server/demo 测试无回归，普通测试和 `run_checks.sh` 不联网。

验收条件：mock drift demo 通过；报告 schema 正确、字段可复算、重复运行字节一致；按 attack surface/capability/tool category 聚合正确；secret、query、raw prompt、session/event ID 和私有路径不出 evidence；现有 runtime decision 保持不变。

## 非目标

- 不实现 risky decision 二次 judge、ensemble 或自动覆盖 local decision。
- 不增加 Console judge 配置 UI、缓存或历史 dashboard。
- 不接入新的外部身份、API key 管理或公共网络依赖。
- 不改变已有 provider、alignment batch、scorecard 或 policy decision schema。

