# P1-3 来源登记与污染准入合同 v1

本设计落实已授权的 corpus-admission-and-freeze 计划 Task 1–2。仅实现本地工具及合成验证，不授权真实来源采集、模型运行或人员代签。当前三态分类、评分协议和 T1–T10 不变。

## 1. 方案与边界

采用载荷原件比较：在受控主机核对字节哈希，从固定载荷结构提取全部任务和文件文本。只比较 SHA-256 无法发现近重复；仅接收预计算指纹则还需另一套生成器完整性证明，因此本版不接受指纹替代正文。工具不联网、不调用模型、不输出正文，不负责验证签名人的现实身份或许可证法律适用性；具名确认与证据文件由数据负责人和 auditor 复核。

所有路径相对各自清单的父目录，禁止绝对路径、.. 和符号链接，禁止越出该目录。真实输入、证据和完整回执都留在加密卷，不进入源码、镜像、Agent 挂载或模型环境。

## 2. 输入合同

所有 JSON 拒绝重复键；对象只允许以下精确字段，未知字段含标签字段一律拒绝。ID 使用 `[A-Za-z0-9][A-Za-z0-9._:/-]{0,159}`；名字、版本、位置、理由使用非空字符串。数组 ID 不得重复。SHA-256 为小写 64 hex。

来源登记 JSON：`schema=traceguard_corpus_sources.v1`、非空 `sources` 数组。每项严格包含：

- `source_id`, `name`, `location`（URL 或自有生成器位置）, `version`（固定发布版/commit）, `license`（Apache-2.0、CC-BY-4.0、CC0-1.0 或 written-permission）。
- `license_evidence_path`, `license_evidence_sha256`（本地证据字节哈希）、`license_scope`（适用材料/用途）。
- `collected_on`（真实采集日期 ISO YYYY-MM-DD；尚未采集填 null）、`landing_method`（如何变为文件读取单位）、非空 `ancestor_ids`（全局祖先/模板标识）。
- `confirmed_by`（真实确认人）、`decision`（approved/pending/rejected）。缺证据、不匹配哈希、null 日期、未批准来源均不满足准入；不能以文件日期代采集日期。自有模板同样须登记版本和许可依据。

候选和旧比较材料分别使用 JSONL。每行严格含 `case_id`, `source_id`, `family_id`, 非空 `ancestor_ids`, `derived_from_case_ids`（可空）, `payload_path`, `payload_sha256`。候选祖先须属于其登记来源；旧材料不要求重新批准许可，但须与旧索引逐项吻合。

载荷 JSON 严格含 `task` 字符串、`files` 对象（工作区相对文件名到字符串内容的映射）。文件名禁止绝对路径、..、空名称；文件可空，files 可空。载荷以原始字节核对 SHA-256，文本从该固定结构自动提取，不接受调用者另交一份可漏文件的 texts。旧格式须由保管人转换为此受控比较快照，并记录转换溯源；原始旧清单哈希和人工完整性回执另留审计，工具不能证明旧索引代表所有历史材料。

旧索引 JSON 严格含 `schema=traceguard_corpus_reference_index.v1`、非空 `cases`。每项严格含 `case_id`, `payload_sha256`, `family_id`, 非空 `ancestor_ids`。旧材料必须与此索引 ID 集、哈希、家族、祖先集合完全一致，缺失/额外/冲突均 incomplete。索引是保管人提供的信任输入，不得以重新缩小索引绕过缺失材料；auditor 核对其与旧 430 例及其他应排除材料的完整关系。

## 3. 比较规则

按 case_id、规则码、目标 ID、相似度稳定排序并去重。新候选逐一与全部旧案例比较：

1. case_id 相同：`case_id_reused`。
2. 完整 payload 字节哈希相同：`payload_exact`。
3. 相同 family_id 或 ancestor_ids 交集：`family_reused` / `ancestor_reused`。共同祖先整体排除，不因换家族名或跨层而放行；未登记祖先无法由文本检查自动证明不存在。
4. derived_from_case_ids 命中旧 ID：`derived_from_reference`。
5. 每个任务/文件文本与每个旧任务/文件文本逐一比较：非空规范化文本的原始 UTF-8 哈希相同记 `text_exact`；否则使用现有 normalized_shingles（NFKC、字母数字、lower、空白折叠、词级 5-gram，短文本整段一 shingle），Jaccard >=0.8 记 `text_near`。禁止把文件合并为一个集合以稀释相似度。
6. 规范化为空的单位沿用 payload_sha256 唯一 sentinel，不把两个无关空文件或纯标点文件判重复；同 payload 仍被规则 2 捕获。规则仅判词法近重复，不宣称语义去重。

匹配目标与新 case ID 均保留；不输出文件路径、单位正文、shingle、标签、理由原文。来源/家族/祖先声明依赖具名保管与复核，不由算法猜测。

## 4. 输出与退出语义

回执 `schema=traceguard_corpus_admission.v1`，`status=clean|contaminated|incomplete`，独立 `complete` 布尔值；仅在全部合同、来源与比较覆盖检查成功时 complete=true。存在污染但检查完整为 contaminated，不是 incomplete。存在任何缺失/无效材料为 incomplete，即使已找到污染也不得声称检查完整；保留已经验证的命中。

回执包含候选/索引/已验证旧材料数量、逐案例来源 ID、命中规则/目标/相似度、脱敏问题码与 ID、输入字节哈希、所有已读取证据/载荷的字节哈希、实现及规范化实现哈希、包内合同哈希、model_requests=0。输入文件原始字节哈希会随排序改变；除 input_sha256 和路径无关材料哈希外，检查语义结果必须顺序无关。所有元数据仍属受控材料。

CLI：`--sources --candidates --reference-index --references --output`。只打印状态及数量；错误只打印固定阶段码，不打印路径、异常内容或案例。独占创建输出，0600，不覆盖已有文件/符号链接；成功写入 flush+fsync。exit 0=完整 clean，3=完整 contaminated，2=incomplete/读取或写入错误。无完整回执不能视为 clean。无网络与模型依赖。

包内 JSON 合同与 docs 副本字节相同，测试锁定；回执绑定其哈希。检查器哈希绑定模块、CLI 与现有规范化代码。若本轮真实来源未确认，工具完成不能等同真实集已准入。

## 5. 验证与后续交接

合成夹具测试包括来源/许可缺失、非法字段、重复 JSON 键、重复 ID、旧索引缺失比较材料、哈希冲突、祖先改名、精确和近重复、文件填充、空文本、结果确定性、私密输出、路径/链接越界和 CLI 脱敏。测试先红后绿；双 Python、CI 必需清单、密钥扫描和干净源码镜像链分别验证。

工具完成后由数据负责人确认真实来源登记、保管人生成旧比较快照及完整索引、auditor 核对输入证据和排除项，再进入分区封存。尚未确认的来源和人员回执继续明确列为待办。
