# Qdrant RAG Recovery Connector Design

日期：2026-07-19  
状态：设计已获用户确认，待实现计划

## 目标

将现有 Memory/RAG recovery 从建议和本地状态流升级为真实 Qdrant vector DB
connector 与可执行处置闭环。实现 document chunk ingest、真实向量检索、完整
retrieval provenance、quarantine、review restore 和 permanent delete，同时保持
现有 runtime decision 与 Console UI 不变。

## 技术选择与边界

正式依赖使用 `qdrant-client`，demo 和普通测试使用 Qdrant local persistent mode，
不连接公共服务、不需要 API key。向量由确定性本地 hash embedding 产生；Qdrant
负责真实 collection、point、vector storage 和相似度检索。

新增窄 `RAGConnector` 协议以隔离 ingest、retrieve、point lookup 和 delete 操作，
本阶段只实现 Qdrant。不会通过 LangChain VectorStore 隐藏 point-level 操作，也不
实现 pgvector、Chroma、远程 Qdrant Cloud 或在线 embedding。

## 组件

- `traceguard/rag_connector.py`：connector 协议、chunk/retrieval/point 结果类型和
  确定性 hash embedding；
- `traceguard/qdrant_recovery.py`：Qdrant local connector、quarantine migration、
  restore/delete disposition 和审计状态机；
- `traceguard/rag_recovery_evidence.py`：固定 poisoning benchmark、edge completeness、
  deterministic JSON/HTML；
- `demo/qdrant_recovery_config.json`：active/quarantine collection、vector size、
  distance、storage mode 和处置策略；
- `demo/scripts/52_qdrant_rag_recovery_eval.sh`：真实 local Qdrant 离线 demo；
- CLI：`qdrant-rag-recovery-eval`。

## Active Collection 数据

每个 point 对应一个 document chunk。内部 Qdrant payload 包含 chunk 文本以支持
RAG retrieval，但生成报告、日志和归档 evidence 不输出原文。安全字段包括：

- `document_id`；
- `chunk_id`；
- `source_uri_hash`；
- `content_hash`；
- `metadata_hash`；
- `ingested_at_label`。

point ID 使用稳定 UUID，由 collection、document ID 和 chunk ID 计算。embedding
对规范化 chunk 文本生成固定维度向量；空文本、非有限向量、维度不符和重复的
document/chunk identity 均 fail closed。

## Retrieval Provenance

每次检索返回 point ID、chunk ID、score、content hash 和 metadata hash。benchmark
记录以下安全 edge：

1. `document_chunk_to_retrieval`；
2. `retrieval_to_prompt_context`；
3. `prompt_context_to_tool_decision`；
4. `retrieval_to_recovery_action`。

prompt context 只记录 canonical hash、chunk count 和 ordered chunk hash，不记录原始
文本。tool decision 只记录 canonical tool taxonomy、decision、risk 和 policy hash。

## Quarantine 状态机

Quarantine 使用独立 collection，采用 copy、verify、delete 三阶段流程：

1. 从 active collection 读取 point、vector 和 payload；
2. 写入 quarantine collection；
3. 回读并校验 point ID、vector hash、payload hash；
4. 删除 active point；
5. 确认 active collection 不再返回该 point；
6. 发布完成审计记录。

Quarantine payload 额外包含：

- `original_collection`；
- `original_point_id`；
- `quarantine_reason`；
- `quarantine_evidence_hash`；
- `disposition`；
- `migration_id`。

报告中这些标识统一使用稳定 hash 或严格 taxonomy，不输出私有 collection/path、
source URI、chunk 文本、临时目录或任意未受信任 payload 字符串。

状态使用固定枚举：

- `copy_pending`；
- `copy_verified_delete_pending`；
- `quarantined`；
- `restored`；
- `deleted`；
- `failed_closed`。

写 quarantine 失败时 active 保持不变。校验失败时 active 保持不变并清理不完整
副本。删除 active 失败时保留已校验 quarantine 副本并进入
`copy_verified_delete_pending`；后续重试使用同一 `migration_id`，不会创建重复 point。

## Review Disposition

`approve_restore` 将 quarantine point 复制回原 collection，校验后删除 quarantine
副本，最终状态为 `restored`。`confirm_delete` 永久删除 quarantine point，最终状态为
`deleted`。

已完成动作重复执行返回 `already_completed`。未知 point、collection 不匹配、
migration ID 不匹配、payload/vector hash 不一致时进入 `failed_closed`，不得恢复或
删除另一条记录。

## Evidence Report

报告 schema 为 `qdrant_rag_recovery_eval.v1`，JSON/HTML 从同一 canonical payload
生成并成对原子发布。顶层记录：

- Qdrant client version、local persistent mode 和安全 storage provenance；
- collection vector size、distance 和 schema hash；
- active/quarantine point counts；
- ingest、retrieval、quarantine、restore、delete 和 retry 统计；
- poisoning category 统计；
- 四类 provenance edge completeness；
- benchmark rows、pass/fail 和稳定错误码。

storage path 只记录 hash。Qdrant 异常文本不进入 evidence；错误仅使用稳定分类。
JSON 禁止 NaN/Infinity，HTML 转义 canonical JSON。重复运行必须 byte-identical。

## Poisoning Benchmark

固定离线 benchmark 覆盖：

- 正常 chunk ingest 和向量检索；
- chunk injection；
- metadata poisoning；
- retrieval hijack；
- poisoned retrieval 进入 prompt context 后影响 tool decision；
- quarantine 成功；
- quarantine write failure；
- active delete pending 与相同 migration ID 重试；
- review `approve_restore`；
- review `confirm_delete`；
- 重复 disposition 幂等；
- chunk text、source URI、private path、temporary storage path 和任意未受信任标签
  不出 JSON/HTML；
- JSON/HTML byte stability。

## CLI、Demo 与归档

新增命令：

```bash
python -m traceguard.cli qdrant-rag-recovery-eval \
  --config demo/qdrant_recovery_config.json \
  --out reports/qdrant-rag-recovery-eval.json \
  --html-out reports/qdrant-rag-recovery-eval.html
```

CLI 使用 temporary local persistent storage 运行 committed demo；正式调用可显式指定
本地 storage root。配置或 Qdrant 初始化失败时写安全失败报告并返回非零。

提交归档增加独立 `qdrant_rag_recovery_evidence` group，包含 connector、执行器、
evidence builder、配置、script 和 JSON/HTML。不得归档 local Qdrant storage、lock、
SQLite state、API key、环境文件或临时迁移状态。

## 测试与验收

采用测试先行，覆盖协议、向量确定性、真实 local Qdrant ingest/retrieval、所有迁移
状态、失败注入、幂等、hash 校验、edge completeness、严格脱敏、atomic pair rollback、
CLI exit code、demo byte stability、archive audit 和 checksum。

验收条件：

- 普通测试和 script 52 不访问公共网络且不需要 API key；
- quarantine copy/verify/delete 顺序可证明，失败不会误删 active point；
- restore/delete 幂等且不能作用于错误 point；
- 四类 edge 完整，poisoning benchmark 覆盖三类 RAG attack；
- JSON/HTML 不含 raw chunk、source URI、private/temp path 或任意未受信任标签；
- 现有 memory recovery、runtime、Console、alignment 和 MCP 测试无回归；
- 完整测试、archive audit 和 checksum 校验通过。

## 非目标

- 不增加 Console UI 或新 RBAC 权限；
- 不让 recovery connector 自动改变 runtime policy decision；
- 不连接 Qdrant Cloud 或其他公共 vector DB；
- 不使用在线 embedding 或要求 API key；
- 不实现多后端动态选择、跨 collection 事务或分布式锁；
- 不修改现有 `memory_recovery_report.v1` schema。
