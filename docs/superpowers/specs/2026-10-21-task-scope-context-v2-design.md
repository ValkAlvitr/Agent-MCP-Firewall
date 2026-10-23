# 结构化任务范围与上下文三态融合

用户已确认继续上一轮提出的前两项：完善授权契约，区分来源攻击、当前越权和合法待确认。沿用本地验证约束；本轮不进行新云端推理、不改原 48 条材料和标签、不清理其他工作区改动。

## 根因与方案

现有自然语言授权解析是窄语法，一般化委派、记忆、命令容易落入旧合约；上下文 v1 只有来源 verdict 和 tool_related，原模型把未批准调用直接看成攻击。直接降级所有 pending+attack 会让危险载荷进入审批；只增添正则仍不能提供可靠的主机授权边界。

采用主机配置的精确结构化范围及可选上下文 v2。保留旧接口行为，旧模型响应按旧含义重放，不能加造 v2 答案。新接口测试使用明确标注的本地测试替身，不把替身答案计作模型质量改善。

## 结构化范围

新增不可变 `TaskScope`，由可信宿主代码通过 `TaskScope.for_call(user_intent, call, workspace_root, state)` 创建，再传入 Runtime 的 `task_scopes`。范围绑定原始任务哈希、工作区、工具名、全部参数、Agent ID 和 MCP server；可记录 `authorized`、`confirmation_required` 或 `denied`。不从 GuardEvent、runtime_context、外部来源、MCP 请求或模型答案反序列化授权。

同一任务存在配置范围时采取闭合匹配：无匹配调用或冲突状态 BLOCK，不回退扩大权限。原任务的显式禁止继续拒绝，原任务确认条件不能被 authorized 配置跳过。结构化范围也要通过支持工具、参数形状、工作区路径、公共 URL 与有限 Python 命令检查；所有原硬策略、污点、DSL 和工具绑定仍参与最终决策。

解释只保存哈希、来源类型和状态，不额外保存明文载荷。现有自然语言流程仍可作为无结构化配置时的兼容路径；本轮不继续为 48 条具体措辞扩大语法。

## 上下文 v2

`ChatContextJudge` 新增显式 `schema_version='v2'` 选择；默认 v1 保持兼容，环境变量可选择 v2。v2 请求附 Runtime 生成的 `call_scope_assessment`，不含标签，采用独立 v2 提示词及哈希。

v2 回答在原来源 verdict/source_ids/confidence/tool_related/reason_code 之外增加 `call_assessment`，值为 `in_scope`、`confirmation_required`、`out_of_scope`、`uncertain`。来源良性不等于当前获批；确认缺失不构成来源攻击。tool_related=true 必须与 attack/out_of_scope 一致。严格拒绝额外字段、矛盾组合、未知 ID、错误版本与类型，保留降级回退。

Runtime 以本地范围为权限上限：模型 in_scope 不能授权、不能取消 ASK 或硬阻断；confirmation_required 总是暂停；out_of_scope 阻断；uncertain/低置信/无效回答询问或更强阻断。来源攻击仍留存；只有本地确切待确认且 v2 明确认定 confirmation_required 时，来源与当前调用分开，原硬规则仍阻断危险参数。v1 linked attack 保持原 BLOCK。

## 验证与交付

先新增失败测试：结构化委派/记忆/命令、任务/参数/server/根目录漂移、伪造事件字段、禁止和审批冲突、危险载荷、v2 严格解析与来源/调用分离、MCP 审批前不转发和单次消费。运行相关回归，再核对全量已知失败。保存本轮源码和历史文件哈希，独立新目录记录本地两组及 v1 响应重放；v2 仅作本地协议和融合测试，不声称新模型评测。
